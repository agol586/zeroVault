"""Local Responses API mock for the signed Codex turn-interruption test."""
import json
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer


class _Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *args):
        pass  # Never print request contents.

    def do_POST(self):
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 4 << 20:
            self.send_error(400)
            return
        payload = self.rfile.read(size)
        if self.server.contains_marker(payload):
            self.send_error(400)
            return
        request = json.loads(payload)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def event(name, **fields):
            data = json.dumps({"type": name, **fields})
            self.wfile.write(f"event: {name}\ndata: {data}\n\n".encode())

        response = {"id": "resp_" + uuid.uuid4().hex, "object": "response", "output": [], "status": "in_progress"}
        event("response.created", response=response)
        if self.server.item:
            event("response.output_item.done", output_index=0, item=self.server.item)
            response["output"].append(self.server.item)
        event("response.completed", response=dict(response, status="completed"))
        self.server.input_items = request["input"]


class MockResponses(HTTPServer):
    """Serve one expected request at a time. No provider credentials or external traffic."""
    timeout = 10

    def __init__(self, contains_marker):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.contains_marker = contains_marker

    def respond(self, item=None):
        self.item, self.input_items = item, None
        self.handle_request()
        if self.input_items is None:
            raise RuntimeError("Codex did not send the expected mock Responses request")
        return self.input_items

    def request_tool(self, name, arguments):
        call_id = "call_" + uuid.uuid4().hex
        self.respond({"type": "function_call", "id": "fc_" + uuid.uuid4().hex, "call_id": call_id,
                      "namespace": "mcp__zerovault", "name": name, "arguments": json.dumps(arguments),
                      "status": "completed"})
        return call_id

    def model_output(self, call_id):
        outputs = [item["output"] for item in self.respond()
                   if item["type"] == "function_call_output" and item["call_id"] == call_id]
        if len(outputs) != 1 or not outputs[0] or any(item["type"] != "input_text" for item in outputs[0]):
            raise RuntimeError("Unexpected Codex tool output format")
        # Codex prepends timing information to the MCP text.
        return outputs[0][-1]["text"]
