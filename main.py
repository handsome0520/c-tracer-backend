import os
import re
import subprocess
import tempfile
import traceback
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pygdbmi.gdbcontroller import GdbController

app = FastAPI()

# 允許前端網頁跨網域呼叫 (CORS)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# 同時相容 x86-64 與 ARM64 的關鍵暫存器
TARGET_REGS = {
    "rip", "rsp", "rbp", "rax", "rdi", "rsi",  # x86-64
    "pc", "sp", "x29", "x30", "x0", "x1"       # ARM64
}

MAX_STEPS = 100  # 防止無窮迴圈卡死後端


class CodeRequest(BaseModel):
    code: str
    randomize_aslr: bool = False  # True 可開啟位址隨機化 (Demo 證明真實記憶體用)


def get_result_payload(responses):
    """從 pygdbmi 回傳清單中抽出 result=done 的 payload"""
    for r in responses:
        if r.get("type") == "result" and r.get("message") == "done":
            return r.get("payload") or {}
    return {}


def wait_for_stop(gdbmi: GdbController, initial_responses=None, max_polls: int = 10):
    """等待 GDB 進入 stopped 狀態或程式結束"""
    responses = initial_responses or []
    for _ in range(max_polls):
        for r in responses:
            msg = r.get("message")
            if msg == "stopped":
                return r.get("payload") or {}
            if msg == "thread-group-exited":
                return {"reason": "exited-normally"}
        responses = gdbmi.get_gdb_response(timeout_sec=0.5, raise_error_on_timeout=False)
    return {"reason": "timeout"}


def clean_address(raw_val: str) -> str:
    """從 '(int *) 0x7fffffffe28c' 中抽出純位址 '0x7fffffffe28c'"""
    match = re.search(r"0x[0-9a-fA-F]+", raw_val)
    return match.group(0) if match else raw_val


def trace_c_code(c_code: str, randomize_aslr: bool = False):
    with tempfile.TemporaryDirectory() as tmpdir:
        src_path = os.path.join(tmpdir, "main.c")
        bin_path = os.path.join(tmpdir, "main")

        with open(src_path, "w", encoding="utf-8") as f:
            f.write(c_code)

        # 1. 真實編譯：-g 保留除錯資訊，-O0 關閉最佳化避免運算被跳過
        compile_res = subprocess.run(
            ["gcc", "-g", "-O0", src_path, "-o", bin_path],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if compile_res.returncode != 0:
            raise HTTPException(status_code=400, detail=f"編譯失敗:\n{compile_res.stderr}")

        # 2. 啟動 GDB MI 控制器
        gdbmi = GdbController()
        steps = []

        try:
            gdbmi.write(f"-file-exec-and-symbols {bin_path}")

            # 預設 GDB 會關閉 ASLR 方便除錯；開啟後每次執行位址都會隨機跳動
            if randomize_aslr:
                gdbmi.write("-gdb-set disable-randomization off")

            # 取得系統所有暫存器名稱對應表 (編號 -> 名稱)
            reg_names_payload = get_result_payload(gdbmi.write("-data-list-register-names"))
            reg_names = reg_names_payload.get("register-names", [])

            # 在 main 設斷點並開始執行
            gdbmi.write("-break-insert main")
            res = gdbmi.write("-exec-run")
            stop_info = wait_for_stop(gdbmi, res)

            for step_idx in range(MAX_STEPS):
                reason = stop_info.get("reason", "")
                if "exited" in reason or reason == "timeout":
                    break

                frame = stop_info.get("frame") or {}
                current_file = frame.get("file", "")

                # 若 step 跳進 printf 等標準函式庫，直接 finish 跳回自己的程式
                if not current_file.endswith("main.c"):
                    res = gdbmi.write("-exec-finish")
                    stop_info = wait_for_stop(gdbmi, res)
                    continue

                # (A) 抓取 Call Stack
                frames_payload = get_result_payload(gdbmi.write("-stack-list-frames"))
                call_stack = [
                    {
                        "level": int(fr.get("level", 0)),
                        "function": fr.get("func", "unknown"),
                        "line": int(fr.get("line", 0)) if fr.get("line") else None,
                    }
                    for fr in frames_payload.get("stack", [])
                ]

                # (B) 抓取真實 CPU 暫存器數值
                reg_vals_payload = get_result_payload(gdbmi.write("-data-list-register-values x"))
                registers = {}
                for item in reg_vals_payload.get("register-values", []):
                    idx = int(item["number"])
                    if idx < len(reg_names) and reg_names[idx] in TARGET_REGS:
                        registers[reg_names[idx].upper()] = item["value"]

                # (C) 抓取區域變數的真實記憶體位址 (&變數) 與數值
                vars_payload = get_result_payload(
                    gdbmi.write("-stack-list-variables --all-values")
                )
                memory = []
                for var in vars_payload.get("variables", []):
                    var_name = var.get("name")
                    var_val = var.get("value", "")
                    addr_payload = get_result_payload(
                        gdbmi.write(f"-data-evaluate-expression &{var_name}")
                    )
                    real_addr = clean_address(addr_payload.get("value", "N/A"))
                    memory.append(
                        {
                            "name": var_name,
                            "address": real_addr,
                            "value": var_val,
                        }
                    )

                steps.append(
                    {
                        "step": step_idx + 1,
                        "line": int(frame.get("line", 0)),
                        "function": frame.get("func", "main"),
                        "call_stack": call_stack,
                        "registers": registers,
                        "memory": memory,
                    }
                )

                # 單步執行（使用 step 才會真正進入自訂 function）
                res = gdbmi.write("-exec-step")
                stop_info = wait_for_stop(gdbmi, res)

            return {"total_steps": len(steps), "steps": steps}

        finally:
            gdbmi.exit()


@app.post("/trace")
def run_trace(req: CodeRequest):
    try:
        return trace_c_code(req.code, req.randomize_aslr)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"{type(e).__name__}: {e}\n{traceback.format_exc()}",
        )