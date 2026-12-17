"""Modern giriş ekranı."""

from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from client.ui import theme as T
from common.protocol import DEFAULT_HOST, DEFAULT_PORT


class LoginFrame(ctk.CTkFrame):
    def __init__(self, master, on_login: Callable[[str, int, str], None]) -> None:
        super().__init__(master, fg_color=T.BG_APP, corner_radius=0)
        self._on_login = on_login

        card = ctk.CTkFrame(
            self,
            fg_color=T.BG_CARD,
            corner_radius=20,
            border_width=1,
            border_color=T.BORDER,
        )
        card.place(relx=0.5, rely=0.5, anchor="center")

        # Üst E2EE rozeti
        badge = ctk.CTkLabel(
            card,
            text="E2EE",
            width=64,
            height=64,
            corner_radius=32,
            fg_color=T.ACCENT,
            text_color="white",
            font=ctk.CTkFont(size=16, weight="bold"),
        )
        badge.pack(pady=(32, 12))

        ctk.CTkLabel(
            card,
            text="Güvenli Mesajlaşma",
            font=ctk.CTkFont(size=24, weight="bold"),
            text_color=T.TEXT_PRIMARY,
        ).pack(padx=48)

        ctk.CTkLabel(
            card,
            text="X.509 Sertifika  •  RSA-2048  •  AES-256-GCM",
            font=ctk.CTkFont(size=12),
            text_color=T.TEXT_SECONDARY,
        ).pack(pady=(4, 24))

        form = ctk.CTkFrame(card, fg_color="transparent")
        form.pack(padx=44, fill="x")

        # Sunucu ve Port yan yana
        row = ctk.CTkFrame(form, fg_color="transparent")
        row.pack(fill="x", pady=(0, 12))
        row.grid_columnconfigure(0, weight=3)
        row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(row, text="Sunucu Adresi", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY).grid(
            row=0, column=0, sticky="w", pady=(0, 4)
        )
        ctk.CTkLabel(row, text="Port", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY).grid(
            row=0, column=1, sticky="w", padx=(10, 0), pady=(0, 4)
        )

        self.host = ctk.CTkEntry(
            row,
            height=38,
            corner_radius=10,
            fg_color=T.BG_INPUT,
            border_color=T.BORDER,
            text_color=T.TEXT_PRIMARY,
            placeholder_text="127.0.0.1",
        )
        self.host.insert(0, DEFAULT_HOST)
        self.host.grid(row=1, column=0, sticky="ew")

        self.port = ctk.CTkEntry(
            row,
            height=38,
            width=84,
            corner_radius=10,
            fg_color=T.BG_INPUT,
            border_color=T.BORDER,
            text_color=T.TEXT_PRIMARY,
            placeholder_text="5555",
        )
        self.port.insert(0, str(DEFAULT_PORT))
        self.port.grid(row=1, column=1, sticky="ew", padx=(10, 0))

        # Kullanıcı adı
        ctk.CTkLabel(form, text="Kullanıcı Adı", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY).pack(
            anchor="w", pady=(0, 4)
        )
        self.username = ctk.CTkEntry(
            form,
            width=300,
            height=40,
            corner_radius=10,
            fg_color=T.BG_INPUT,
            border_color=T.BORDER,
            text_color=T.TEXT_PRIMARY,
            placeholder_text="ör. ali",
        )
        self.username.pack(fill="x")
        self.username.bind("<Return>", lambda _e: self._submit())

        self.status = ctk.CTkLabel(
            form,
            text="",
            font=ctk.CTkFont(size=12),
            text_color=T.DANGER,
            wraplength=300,
            justify="center",
        )
        self.status.pack(pady=(10, 6))

        self.button = ctk.CTkButton(
            form,
            text="Bağlan ve Giriş Yap",
            height=42,
            corner_radius=10,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=T.ACCENT,
            hover_color=T.ACCENT_HOVER,
            command=self._submit,
        )
        self.button.pack(fill="x", pady=(4, 28))

        self.after(100, self.username.focus)

    def _submit(self) -> None:
        user = self.username.get().strip()
        host = self.host.get().strip() or DEFAULT_HOST
        try:
            port = int(self.port.get().strip())
        except ValueError:
            self.show_error("Port geçerli bir sayı olmalıdır.")
            return
        if not user:
            self.show_error("Kullanıcı adı boş bırakılamaz.")
            return
        self.status.configure(text="Sertifika doğrulanıyor ve bağlanılıyor...", text_color=T.TEXT_SECONDARY)
        self.button.configure(state="disabled")
        self._on_login(host, port, user)

    def show_error(self, text: str) -> None:
        self.status.configure(text=text, text_color=T.DANGER)
        self.button.configure(state="normal")
