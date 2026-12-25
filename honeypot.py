"""Tiny low-interaction honeypot: a fake login that only records attempts."""
import json
import socket
import threading
from datetime import datetime, timezone

HOST = "127.0.0.1"   # use "0.0.0.0" to accept connections from your lab network
PORT = 2222
LOG_FILE = "honeypot_log.jsonl"
MAX_INPUT = 100      # characters kept per answer
slots = threading.BoundedSemaphore(20)   # limit simultaneous visitors
log_lock = threading.Lock()


def log(event):
    event["time"] = datetime.now(timezone.utc).isoformat()
    line = json.dumps(event)   # escapes control characters from visitors
    print(line)
    with log_lock, open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def ask(conn, reader, prompt):
    conn.sendall(prompt)
    return reader.readline(MAX_INPUT).decode("utf-8", "replace").strip()


def handle(conn, addr):
    ip, port = addr
    try:
        with conn, conn.makefile("rb") as reader:
            conn.settimeout(30)
            log({"ip": ip, "port": port, "event": "connect"})
            conn.sendall(b"Ubuntu 22.04 LTS\r\n")
            for _ in range(3):
                user = ask(conn, reader, b"login: ")
                password = ask(conn, reader, b"Password: ")
                log({"ip": ip, "event": "login_attempt",
                     "user": user, "password": password})
                conn.sendall(b"Login incorrect\r\n")
    except OSError:
        pass   # visitor disconnected or timed out
    finally:
        slots.release()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()
        print(f"Honeypot listening on {HOST}:{PORT} (Ctrl+C to stop)")
        while True:
            conn, addr = server.accept()
            if not slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
