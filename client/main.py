"""İstemci uygulaması giriş noktası.  Çalıştırma: python -m client.main"""

from __future__ import annotations

import queue
import threading

import customtkinter as ctk

from client.network_client import ClientError, NetworkClient
from client.ui.login_frame import LoginFrame
from client.ui.main_window import MainFrame


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.title("BSM-451 Güvenli Mesajlaşma")
        self.geometry("960x620")
        self.minsize(760, 480)

        self._events: queue.Queue = queue.Queue()
        self._client: NetworkClient | None = None
        self._frame: ctk.CTkFrame | None = None
        self._backlog: list = []
        self._show_login()
        self.after(80, self._pump)
        self.protocol("WM_DELETE_WINDOW", self._close)

    # Ağ thread'inden gelen olayları ana thread'e aktarır
    def _pump(self) -> None:
        try:
            while True:
                name, data = self._events.get_nowait()
                if name == '_call':
                    data()
                else:
                    self._handle(name, data)
        except queue.Empty:
            pass
        self.after(80, self._pump)

    def _post(self, fn) -> None:
        self._events.put(('_call', fn))

    def _handle(self, name: str, data: dict) -> None:
        if name == "disconnected":
            self._show_login("Sunucu bağlantısı koptu.")
        elif isinstance(self._frame, MainFrame):
            self._frame.handle_event(name, data)
        else:
            self._backlog.append((name, data))  # ana ekran açılınca işlenecek

    def _swap(self, frame: ctk.CTkFrame) -> None:
        if self._frame is not None:
            self._frame.destroy()
        self._frame = frame
        frame.pack(fill="both", expand=True)

    def _show_login(self, message: str = "") -> None:
        if self._client is not None:
            self._client.disconnect()
            self._client = None
        login = LoginFrame(self, self._login)
        self._swap(login)
        if message:
            login.show_error(message)

    def _login(self, host: str, port: int, username: str) -> None:
        self._backlog = []
        client = NetworkClient(lambda n, d: self._events.put((n, d)))

        def work() -> None:
            try:
                client.connect(host, port, username)
            except ClientError as exc:
                msg = str(exc)
                self._events.put(('_call', lambda: self._login_failed(msg)))
                return
            self._events.put(('_call', lambda: self._login_ok(client)))

        threading.Thread(target=work, daemon=True).start()

    def _login_failed(self, msg: str) -> None:
        if isinstance(self._frame, LoginFrame):
            self._frame.show_error(msg)

    def _login_ok(self, client: NetworkClient) -> None:
        self._client = client
        main = MainFrame(self, client, self._show_login, self._post)
        self._swap(main)
        backlog, self._backlog = self._backlog, []
        for name, data in backlog:
            main.handle_event(name, data)
        self.title(f"BSM-451 Güvenli Mesajlaşma — {client.username}")

    def _close(self) -> None:
        if self._client is not None:
            self._client.disconnect()
        self.destroy()


def main() -> None:
    App().mainloop()


if __name__ == "__main__":
    main()



