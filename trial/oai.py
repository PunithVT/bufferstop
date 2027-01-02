import json,sys
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
script=json.load(open(sys.argv[1],encoding="utf8")); port=int(sys.argv[2]); log=sys.argv[3]
class H(BaseHTTPRequestHandler):
    def log_message(s,*a):pass
    def do_GET(s): s.out(b'{"models":[],"data":[]}',"application/json")
    def out(s,b,t):
        s.send_response(200);s.send_header("content-type",t);s.send_header("content-length",str(len(b)));s.end_headers();s.wfile.write(b)
    def do_POST(s):
        b=json.loads(s.rfile.read(int(s.headers["content-length"])))
        inp=b.get("input",[]); n=sum(1 for i in inp if isinstance(i,dict) and str(i.get("type","")).endswith("call_output"))
        with open(log,"a",encoding="utf8") as f: f.write(json.dumps({"n":n,"tools":[t.get("name") or t["type"] for t in b.get("tools",[])],"out":inp[-1].get("output") if inp and n else None})+"\n")
        if n<len(script) and b.get("tools"):
            kind,name,val=script[n]
            ns={}
            if "::" in name: ns={"namespace":name.split("::")[0]}; name=name.split("::")[1]
            item={"type":"custom_tool_call","id":f"ctc_{n}","call_id":f"call_{n}","name":name,"input":val} if kind=="custom" else {"type":"function_call","id":f"fc_{n}","call_id":f"call_{n}","name":name,**ns,"arguments":json.dumps(val),"status":"completed"}
        else: item={"type":"message","id":f"m{n}","role":"assistant","status":"completed","content":[{"type":"output_text","text":"done","annotations":[]}]}
        r={"id":f"r{n}","object":"response","created_at":1,"model":b["model"],"status":"completed","output":[item],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2,"input_tokens_details":{"cached_tokens":0},"output_tokens_details":{"reasoning_tokens":0}}}
        ev=[{"type":"response.created","response":r|{"status":"in_progress","output":[]}},{"type":"response.output_item.added","output_index":0,"item":item},{"type":"response.output_item.done","output_index":0,"item":item},{"type":"response.completed","response":r}]
        s.out("".join(f"event: {e['type']}\ndata: {json.dumps(e|{'sequence_number':i})}\n\n" for i,e in enumerate(ev)).encode(),"text/event-stream")
ThreadingHTTPServer(("127.0.0.1",port),H).serve_forever()
