from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import asyncio
import threading
from packet_capture import analyzer, start_capture

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# bridge100으로 캡처
capture_thread = threading.Thread(
    target=lambda: start_capture('vmenet0'),
    daemon=True
)
capture_thread.start()

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    
    try:
        while True:
            threats = analyzer.detect_threats()
            
            data = {
                "packets": analyzer.recent_packets[-10:],
                "threats": threats,
                "stats": analyzer.get_stats()
            }

            await websocket.send_json(data)
            analyzer.reset_stats()
            await asyncio.sleep(1)
            
    except WebSocketDisconnect:
        print("❌ WebSocket 연결 끊김")
    except Exception as e:
        print(f"❌ 에러 발생: {e}")

@app.get("/")
async def root():
    return {"message": "Packet Analyzer Backend Running"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
