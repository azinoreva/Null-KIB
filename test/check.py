import asyncio
import json
import websockets

TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2MTpjZTc3MDk1NWYzMDJlMzJjOmV5SmhiR2NpT2lKa2FYSWlMQ0psYm1NaU9pSkJNalUyUjBOTklpd2lkSGx3SWpvaVNsZEZJbjAuLnBSUG82a1BJbVpaT3Z4XzguNXloLUlfd2gwYVZHc2NQQlpZcWpFa01fR2VpOXVXZlVaVzdMcXZ6NlplSzdtZHFteF92Nnlmblg3aV95OTMtZ25pd2pVajRJNEFXX0tiN2VjTWhfVlJYcUFGcWVjZmJGUVN3Um8tUGJDYXZXcVpnbi43WXM4MTZQb1ZIR0ljeHM2WHNsamlBIiwiaWF0IjoxNzgzMzA2NDU4LCJleHAiOjE3ODMzOTI4NTh9.V0SYXfYrX74yr2VU_voCuUBE-R32DplqSnitOfWVubU"
# Note: the websocket route is mounted under /api/websocket/tunnel
URL = f"ws://localhost:8000/api/websocket/tunnel?token={TOKEN}"


async def main():
    try:
        async with websockets.connect(URL) as websocket:
            print("Connected!")

            # Send a heartbeat/idg packet
            await websocket.send(
                json.dumps({
                    "type": "idg"
                })
            )

            print("Heartbeat sent.")

            # Listen forever
            while True:
                message = await websocket.recv()
                print("Received:", message)

    except websockets.exceptions.InvalidStatusCode as e:
        # HTTP status code returned by the server during handshake
        status = getattr(e, 'status_code', None)
        print(f"Connection failed: server rejected WebSocket connection: HTTP {status}")
    except ConnectionRefusedError:
        print("Connection failed: server not reachable (connection refused)")
    except Exception as e:
        print("Connection failed:", e)


if __name__ == "__main__":
    asyncio.run(main())