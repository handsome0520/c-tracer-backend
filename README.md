# c-tracer-backend
在workspace裡面的main.py執行 sudo apt update && sudo apt install -y gcc gdb

pip install fastapi uvicorn pygdbmi

uvicorn main:app --host 0.0.0.0 --port 8000 --reload

點擊port裡面的forward address網頁切到/docs 然後點擊右上角的try it on 並貼上

{
  "code": "#include <stdio.h>\nint add(int a, int b) {\n    int sum = a + b;\n    return sum;\n}\nint main() {\n    int res = add(1, 1);\n    return 0;\n}",
  "randomize_aslr": true
}

按底下的excuse 底下出現code 200就成功了

點擊index.html
