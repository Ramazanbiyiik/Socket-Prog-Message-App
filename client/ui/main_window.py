"""Modern ana sohbet ekranı: zengin avatarlı liste, arama, baloncuklu sohbet."""

from __future__ import annotations

import json
import threading
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import customtkinter as ctk

from client.network_client import ClientError, NetworkClient
from client.ui import theme as T
from client.ui.group_dialog import GroupDialog

Conv = tuple  # ("broadcast",) | ("direct", user) | ("group", id)
BROADCAST: Conv = ("broadcast",)


def _hhmm(ts: str) -> str:
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone()
        return dt.strftime("%H:%M")
    except ValueError:
        return datetime.now().strftime("%H:%M")


class MainFrame(ctk.CTkFrame):
    def __init__(
        self,
        master,
        client: NetworkClient,
        on_logout: Callable[[], None],
        post: Callable[[Callable[[], None]], None],
    ) -> None:
        super().__init__(master, fg_color=T.BG_APP, corner_radius=0)
        self.post = post
        self.client = client
        self._on_logout = on_logout
        self.current: Conv = BROADCAST
        self.history: dict[Conv, list[tuple[str, str, str]]] = defaultdict(list)
        self.unread: dict[Conv, int] = defaultdict(int)
        self._row_widgets: dict[Conv, tuple[ctk.CTkFrame, ctk.CTkLabel | None]] = {}
        self._search_var = ctk.StringVar(value="")
        self._hist_file = Path("data/client_keys") / f"{client.username}_history.json"
        self._load_history()

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_sidebar()
        self._build_chat()
        self.refresh_lists()
        self.select(BROADCAST)

    # ---------------------------------------------- yerel geçmiş (kalıcı)
    @staticmethod
    def _key(conv: Conv) -> str:
        return ":".join(str(x) for x in conv)

    @staticmethod
    def _unkey(s: str) -> Conv:
        parts = s.split(":", 1)
        if parts[0] == "group":
            return ("group", int(parts[1]))
        return tuple(parts)

    def _load_history(self) -> None:
        try:
            raw = json.loads(self._hist_file.read_text(encoding="utf-8"))
            for k, items in raw.items():
                self.history[self._unkey(k)] = [tuple(i) for i in items]
        except (OSError, ValueError):
            pass

    def _save_history(self) -> None:
        try:
            self._hist_file.parent.mkdir(parents=True, exist_ok=True)
            data = {self._key(c): v for c, v in self.history.items()}
            self._hist_file.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    # ------------------------------------------------------------ sol panel
    def _build_sidebar(self) -> None:
        side = ctk.CTkFrame(self, width=300, corner_radius=0, fg_color=T.BG_SIDEBAR)
        side.grid(row=0, column=0, sticky="nsew")
        side.grid_propagate(False)
        side.grid_columnconfigure(0, weight=1)
        side.grid_rowconfigure(4, weight=1)

        # Sağ ince ayırıcı çizgi
        sep = ctk.CTkFrame(self, width=1, corner_radius=0, fg_color=T.BORDER)
        sep.grid(row=0, column=0, sticky="nse")

        # Profil kartı
        profile = ctk.CTkFrame(side, fg_color=T.BG_CARD, corner_radius=14, border_width=1, border_color=T.BORDER)
        profile.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 10))
        profile.grid_columnconfigure(1, weight=1)

        uname = self.client.username or "?"
        ctk.CTkLabel(
            profile,
            text=uname[:1].upper(),
            width=40,
            height=40,
            corner_radius=20,
            fg_color=T.avatar_color(uname),
            text_color="white",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).grid(row=0, column=0, rowspan=2, padx=(12, 10), pady=10)

        ctk.CTkLabel(
            profile, text=uname, font=ctk.CTkFont(size=15, weight="bold"), text_color=T.TEXT_PRIMARY, anchor="w"
        ).grid(row=0, column=1, sticky="sw", pady=(9, 0))

        st_row = ctk.CTkFrame(profile, fg_color="transparent")
        st_row.grid(row=1, column=1, sticky="nw", pady=(2, 9))
        ctk.CTkFrame(st_row, width=8, height=8, corner_radius=4, fg_color=T.SUCCESS).pack(side="left", pady=3, padx=(0, 6))
        ctk.CTkLabel(
            st_row, text="Çevrimiçi  •  E2EE Aktif", font=ctk.CTkFont(size=11), text_color=T.SUCCESS
        ).pack(side="left")

        # Arama kutusu
        search = ctk.CTkEntry(
            side,
            height=36,
            corner_radius=10,
            fg_color=T.BG_INPUT,
            border_width=1,
            border_color=T.BORDER,
            text_color=T.TEXT_PRIMARY,
            placeholder_text="Kişi veya grup ara...",
            textvariable=self._search_var,
        )
        search.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 8))
        self._search_var.trace_add("write", lambda *_: self.refresh_lists())

        # Yeni Grup butonu
        ctk.CTkButton(
            side,
            text="+  Yeni Grup Oluştur",
            height=36,
            corner_radius=10,
            fg_color=T.ACCENT,
            hover_color=T.ACCENT_HOVER,
            text_color="white",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self.open_group_dialog,
        ).grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 6))

        # Offline bildirim bandı
        self.offline_banner = ctk.CTkLabel(
            side,
            text="",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=T.WARNING,
            wraplength=260,
            justify="left",
        )
        self.offline_banner.grid(row=3, column=0, padx=16, pady=(2, 2), sticky="w")

        # Sohbet listesi (ince, arka plana uyumlu scrollbar)
        self.list_frame = ctk.CTkScrollableFrame(
            side,
            fg_color="transparent",
            corner_radius=0,
            scrollbar_button_color=T.SCROLLBAR,
            scrollbar_button_hover_color=T.SCROLLBAR_HOVER,
        )
        self.list_frame.grid(row=4, column=0, sticky="nsew", padx=8, pady=4)

        # Çıkış butonu
        ctk.CTkButton(
            side,
            text="Çıkış Yap",
            height=36,
            corner_radius=10,
            fg_color="transparent",
            border_width=1,
            border_color=T.BORDER,
            hover_color=T.DANGER,
            text_color=T.TEXT_SECONDARY,
            command=self._on_logout,
        ).grid(row=5, column=0, padx=14, pady=(4, 14), sticky="ew")

    # ------------------------------------------------------------ sağ sohbet alanı
    def _build_chat(self) -> None:
        chat = ctk.CTkFrame(self, corner_radius=0, fg_color=T.BG_APP)
        chat.grid(row=0, column=1, sticky="nsew")
        chat.grid_columnconfigure(0, weight=1)
        chat.grid_rowconfigure(1, weight=1)

        # Üst başlık çubuğu
        header = ctk.CTkFrame(chat, height=68, corner_radius=0, fg_color=T.BG_CARD)
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(1, weight=1)
        header.grid_propagate(False)

        self.header_avatar = ctk.CTkLabel(
            header,
            text="#",
            width=40,
            height=40,
            corner_radius=20,
            fg_color=T.ACCENT,
            text_color="white",
            font=ctk.CTkFont(size=16, weight="bold"),
        )
        self.header_avatar.grid(row=0, column=0, rowspan=2, padx=(20, 12), pady=14)

        self.title_label = ctk.CTkLabel(
            header, text="", font=ctk.CTkFont(size=16, weight="bold"), text_color=T.TEXT_PRIMARY, anchor="w"
        )
        self.title_label.grid(row=0, column=1, sticky="sw", pady=(12, 0))

        self.subtitle_label = ctk.CTkLabel(
            header, text="", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY, anchor="w"
        )
        self.subtitle_label.grid(row=1, column=1, sticky="nw", pady=(0, 10))

        # E2EE rozeti (sağ üst)
        e2ee_pill = ctk.CTkFrame(header, fg_color=T.SUCCESS_BG, corner_radius=12, border_width=1, border_color="#166534")
        e2ee_pill.grid(row=0, column=2, rowspan=2, padx=20)
        ctk.CTkFrame(e2ee_pill, width=8, height=8, corner_radius=4, fg_color=T.SUCCESS).pack(side="left", padx=(10, 6), pady=8)
        ctk.CTkLabel(
            e2ee_pill, text="E2EE  •  AES-256-GCM", font=ctk.CTkFont(size=11, weight="bold"), text_color=T.SUCCESS
        ).pack(side="left", padx=(0, 12), pady=6)

        # Header alt ince çizgi
        ctk.CTkFrame(chat, height=1, corner_radius=0, fg_color=T.BORDER).grid(row=0, column=0, sticky="sew")

        # Mesaj baloncukları alanı
        self.messages_frame = ctk.CTkScrollableFrame(
            chat,
            fg_color=T.BG_APP,
            corner_radius=0,
            scrollbar_button_color=T.SCROLLBAR,
            scrollbar_button_hover_color=T.SCROLLBAR_HOVER,
        )
        self.messages_frame.grid(row=1, column=0, sticky="nsew", padx=8, pady=6)
        self.messages_frame.grid_columnconfigure(0, weight=1)

        # Alt mesaj giriş çubuğu
        bottom_wrap = ctk.CTkFrame(chat, fg_color=T.BG_APP, corner_radius=0)
        bottom_wrap.grid(row=2, column=0, sticky="ew", padx=20, pady=(4, 18))
        bottom_wrap.grid_columnconfigure(0, weight=1)

        bottom = ctk.CTkFrame(bottom_wrap, fg_color=T.BG_CARD, corner_radius=16, border_width=1, border_color=T.BORDER)
        bottom.grid(row=0, column=0, sticky="ew")
        bottom.grid_columnconfigure(0, weight=1)

        self.entry = ctk.CTkEntry(
            bottom,
            height=44,
            border_width=0,
            fg_color="transparent",
            text_color=T.TEXT_PRIMARY,
            font=ctk.CTkFont(size=13),
            placeholder_text="Şifreli mesajınızı yazın ve Enter'a basın...",
        )
        self.entry.grid(row=0, column=0, sticky="ew", padx=(16, 8), pady=4)
        self.entry.bind("<Return>", lambda _e: self.send())

        ctk.CTkButton(
            bottom,
            text="Gönder",
            width=96,
            height=36,
            corner_radius=12,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=T.ACCENT,
            hover_color=T.ACCENT_HOVER,
            command=self.send,
        ).grid(row=0, column=1, padx=(0, 8), pady=6)

    # ------------------------------------------------------- zengin liste öğeleri
    def _make_list_row(
        self,
        conv: Conv,
        title: str,
        subtitle: str,
        avatar_text: str,
        avatar_bg: str,
        dot_color: str | None = None,
    ) -> None:
        is_active = conv == self.current
        card = ctk.CTkFrame(
            self.list_frame,
            fg_color=T.BG_ACTIVE if is_active else "transparent",
            corner_radius=12,
            border_width=1 if is_active else 0,
            border_color=T.BG_ACTIVE_BORDER if is_active else T.BORDER,
            cursor="hand2",
        )
        card.pack(fill="x", padx=4, pady=3)
        card.grid_columnconfigure(1, weight=1)

        av = ctk.CTkLabel(
            card,
            text=avatar_text,
            width=36,
            height=36,
            corner_radius=18,
            fg_color=avatar_bg,
            text_color="white",
            font=ctk.CTkFont(size=14, weight="bold"),
        )
        av.grid(row=0, column=0, rowspan=2, padx=(10, 10), pady=8)

        lbl_t = ctk.CTkLabel(
            card, text=title, font=ctk.CTkFont(size=13, weight="bold"), text_color=T.TEXT_PRIMARY, anchor="w"
        )
        lbl_t.grid(row=0, column=1, sticky="sw", pady=(7, 0))

        sub_row = ctk.CTkFrame(card, fg_color="transparent")
        sub_row.grid(row=1, column=1, sticky="nw", pady=(1, 7))
        if dot_color:
            ctk.CTkFrame(sub_row, width=7, height=7, corner_radius=4, fg_color=dot_color).pack(
                side="left", pady=4, padx=(0, 5)
            )
        lbl_s = ctk.CTkLabel(
            sub_row, text=subtitle, font=ctk.CTkFont(size=11), text_color=T.TEXT_SECONDARY, anchor="w"
        )
        lbl_s.pack(side="left")

        unread_n = self.unread.get(conv, 0)
        badge: ctk.CTkLabel | None = None
        if unread_n > 0:
            badge = ctk.CTkLabel(
                card,
                text=str(unread_n),
                width=22,
                height=22,
                corner_radius=11,
                fg_color=T.ACCENT,
                text_color="white",
                font=ctk.CTkFont(size=11, weight="bold"),
            )
            badge.grid(row=0, column=2, rowspan=2, padx=(6, 10))

        # Tüm alt widget'lara tıklama & hover bağla
        def on_click(_e=None, c=conv):
            self.select(c)

        def on_enter(_e=None, w=card, c=conv):
            if c != self.current:
                w.configure(fg_color=T.BG_HOVER)

        def on_leave(_e=None, w=card, c=conv):
            if c != self.current:
                w.configure(fg_color="transparent")

        for w in (card, av, lbl_t, sub_row, lbl_s):
            w.bind("<Button-1>", on_click)
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)

        self._row_widgets[conv] = (card, badge)

    def refresh_lists(self) -> None:
        for child in self.list_frame.winfo_children():
            child.destroy()
        self._row_widgets.clear()

        q = self._search_var.get().strip().lower()

        # Broadcast kanalı
        if not q or "herkese" in q or "broadcast" in q:
            online_cnt = sum(1 for u in self.client.users if u["online"])
            self._make_list_row(
                BROADCAST,
                "Herkese (Broadcast)",
                f"{online_cnt} çevrimiçi kullanıcı",
                "#",
                T.ACCENT,
            )

        # Gruplar
        groups = [g for g in self.client.groups if not q or q in g["group_name"].lower()]
        ctk.CTkLabel(
            self.list_frame, text="GRUPLAR", text_color=T.TEXT_MUTED, font=ctk.CTkFont(size=11, weight="bold")
        ).pack(anchor="w", padx=12, pady=(12, 4))
        if not groups:
            ctk.CTkLabel(
                self.list_frame, text="Grup bulunamadı", text_color=T.TEXT_MUTED, font=ctk.CTkFont(size=12)
            ).pack(anchor="w", padx=14, pady=2)
        for g in groups:
            self._make_list_row(
                ("group", g["group_id"]),
                g["group_name"],
                f"{len(g['members'])} üye",
                g["group_name"][:1].upper(),
                T.avatar_color(g["group_name"]),
            )

        # Kullanıcılar
        others = [
            u
            for u in self.client.users
            if u["username"] != self.client.username and (not q or q in u["username"].lower())
        ]
        others.sort(key=lambda u: (not u["online"], u["username"]))
        ctk.CTkLabel(
            self.list_frame, text="KULLANICILAR", text_color=T.TEXT_MUTED, font=ctk.CTkFont(size=11, weight="bold")
        ).pack(anchor="w", padx=12, pady=(14, 4))
        if not others:
            ctk.CTkLabel(
                self.list_frame, text="Kullanıcı bulunamadı", text_color=T.TEXT_MUTED, font=ctk.CTkFont(size=12)
            ).pack(anchor="w", padx=14, pady=2)
        for u in others:
            self._make_list_row(
                ("direct", u["username"]),
                u["username"],
                "Çevrimiçi" if u["online"] else "Çevrimdışı",
                u["username"][:1].upper(),
                T.avatar_color(u["username"]),
                dot_color=T.SUCCESS if u["online"] else T.OFFLINE,
            )

    # ---------------------------------------------------------- sohbet
    def _conv_header(self, conv: Conv) -> tuple[str, str, str, str]:
        if conv[0] == "broadcast":
            online_cnt = sum(1 for u in self.client.users if u["online"])
            return "Herkese Açık (Broadcast)", f"Çevrimiçi {online_cnt} kullanıcıya uçtan uca şifreli yayın", "#", T.ACCENT
        if conv[0] == "group":
            g = next((g for g in self.client.groups if g["group_id"] == conv[1]), None)
            if g:
                return g["group_name"], f"Üyeler: {', '.join(g['members'])}", g["group_name"][:1].upper(), T.avatar_color(g["group_name"])
            return "Grup", "", "G", T.ACCENT
        online = next((u["online"] for u in self.client.users if u["username"] == conv[1]), False)
        status = "Çevrimiçi" if online else "Çevrimdışı — mesaj sunucuda şifreli bekletilir"
        return conv[1], status, conv[1][:1].upper(), T.avatar_color(conv[1])

    def select(self, conv: Conv) -> None:
        self.current = conv
        self.unread[conv] = 0
        title, sub, av_txt, av_bg = self._conv_header(conv)
        self.title_label.configure(text=title)
        self.subtitle_label.configure(text=sub)
        self.header_avatar.configure(text=av_txt, fg_color=av_bg)
        self.refresh_lists()
        self._render()
        self.entry.focus()

    def _render(self) -> None:
        for child in self.messages_frame.winfo_children():
            child.destroy()

        # Üst E2EE bilgi bandı
        info = ctk.CTkLabel(
            self.messages_frame,
            text="Bu sohbetteki mesajlar X.509 sertifika ve AES-256-GCM ile uçtan uca şifrelenir.",
            fg_color=T.BG_PILL,
            text_color=T.TEXT_SECONDARY,
            corner_radius=10,
            padx=16,
            pady=6,
            font=ctk.CTkFont(size=11),
        )
        info.pack(pady=(12, 16))

        items = self.history[self.current]
        if not items:
            ctk.CTkLabel(
                self.messages_frame,
                text="Henüz mesaj yok. İlk şifreli mesajı gönderin.",
                text_color=T.TEXT_MUTED,
                font=ctk.CTkFont(size=13),
            ).pack(pady=30)
            return
        for t, sender, text in items:
            self._append_bubble(t, sender, text)
        self._scroll_bottom()

    def _scroll_bottom(self) -> None:
        self.messages_frame.update_idletasks()
        try:
            self.messages_frame._parent_canvas.yview_moveto(1.0)
        except Exception:
            pass

    def _append_bubble(self, t: str, sender: str, text: str) -> None:
        # "Henüz mesaj yok" yazısı varsa sil
        for child in list(self.messages_frame.winfo_children())[1:]:
            if isinstance(child, ctk.CTkLabel) and "Henüz mesaj yok" in str(child.cget("text")):
                child.destroy()

        row = ctk.CTkFrame(self.messages_frame, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=4)

        if sender == "!":
            ctk.CTkLabel(
                row,
                text=text,
                fg_color=T.BUBBLE_SYS,
                text_color=T.WARNING,
                corner_radius=10,
                padx=14,
                pady=6,
                font=ctk.CTkFont(size=12),
                wraplength=480,
            ).pack(anchor="center")
            return

        mine = sender == self.client.username
        is_bad = text.startswith("[Mesaj çözülemedi")
        bg = T.BUBBLE_ME if mine else T.BUBBLE_OTHER
        txt_col = T.DANGER if is_bad else T.TEXT_PRIMARY

        if not mine:
            holder = ctk.CTkFrame(row, fg_color="transparent")
            holder.pack(anchor="w")
            ctk.CTkLabel(
                holder,
                text=sender[:1].upper(),
                width=30,
                height=30,
                corner_radius=15,
                fg_color=T.avatar_color(sender),
                text_color="white",
                font=ctk.CTkFont(size=12, weight="bold"),
            ).pack(side="left", anchor="n", padx=(0, 8), pady=2)
            parent = holder
        else:
            parent = row

        bubble = ctk.CTkFrame(
            parent,
            fg_color=bg,
            corner_radius=16,
            border_width=0 if mine else 1,
            border_color=T.BORDER,
        )
        if mine:
            bubble.pack(anchor="e", padx=(120, 0))
        else:
            bubble.pack(side="left", padx=(0, 120))

        if not mine:
            ctk.CTkLabel(
                bubble,
                text=sender,
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color=T.avatar_color(sender),
                anchor="w",
            ).pack(anchor="w", padx=14, pady=(8, 0))

        ctk.CTkLabel(
            bubble,
            text=text,
            font=ctk.CTkFont(size=13),
            text_color=txt_col,
            wraplength=440,
            justify="left",
            anchor="w",
        ).pack(anchor="w", padx=14, pady=(8 if mine else 2, 2))

        ctk.CTkLabel(
            bubble,
            text=f"{t}  ✓" if mine else t,
            font=ctk.CTkFont(size=10),
            text_color="#BFDBFE" if mine else T.TEXT_MUTED,
            anchor="e",
        ).pack(anchor="e", padx=14, pady=(0, 6))

    def _add_history(self, conv: Conv, sender: str, text: str, ts: str = "") -> None:
        t = _hhmm(ts)
        self.history[conv].append((t, sender, text))
        if sender != "!":
            self._save_history()
        if conv == self.current:
            self._append_bubble(t, sender, text)
            self._scroll_bottom()
        elif sender != self.client.username:
            self.unread[conv] += 1
            self.refresh_lists()

    # ------------------------------------------------------------ gönderme
    def send(self) -> None:
        text = self.entry.get().strip()
        if not text:
            return
        conv = self.current
        self.entry.delete(0, "end")

        def work() -> None:
            try:
                if conv[0] == "broadcast":
                    self.client.send_broadcast(text)
                elif conv[0] == "group":
                    self.client.send_group(conv[1], text)
                else:
                    self.client.send_direct(conv[1], text)
                self.post(lambda: self._add_history(conv, self.client.username or "", text, ""))
            except ClientError as exc:
                err = f"Gönderilemedi: {exc}"
                self.post(lambda: self._add_history(conv, "!", err))

        threading.Thread(target=work, daemon=True).start()

    def open_group_dialog(self) -> None:
        users = [u["username"] for u in self.client.users if u["username"] != self.client.username]

        def create(name: str, members: list[str]) -> str | None:
            try:
                self.client.create_group(name, members)
                return None
            except ClientError as exc:
                return str(exc)

        GroupDialog(self, users, create)

    # ------------------------------------------------- ağ olayları (ana thread)
    def handle_event(self, name: str, data: dict[str, Any]) -> None:
        if name == "users":
            self.refresh_lists()
            title, sub, av_txt, av_bg = self._conv_header(self.current)
            self.title_label.configure(text=title)
            self.subtitle_label.configure(text=sub)
            self.header_avatar.configure(text=av_txt, fg_color=av_bg)
        elif name == "groups":
            self.refresh_lists()
        elif name == "group_created":
            self.client.refresh_groups()
        elif name == "message":
            self._on_message(data)
        elif name == "offline_summary":
            n = data["count"]
            self.offline_banner.configure(text=f"Çevrimdışıyken {n} yeni mesaj geldi." if n else "")
        elif name == "error":
            self._add_history(self.current, "!", f"Sunucu hatası: {data.get('message')}")

    def _on_message(self, d: dict[str, Any]) -> None:
        if d["kind"] == "broadcast":
            conv: Conv = BROADCAST
        elif d["kind"] == "group":
            conv = ("group", d["group_id"])
        else:
            conv = ("direct", d["sender"])
        prefix = "[Çevrimdışı] " if d["offline"] else ""
        sender = d["sender"]
        text = f"{prefix}{d['text']}" + ("" if d["verified"] or d["text"].startswith("[") else "  (imza doğrulanamadı)")
        self._add_history(conv, sender, text, d["timestamp"])
