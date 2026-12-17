"""Modern grup oluşturma penceresi."""

from __future__ import annotations

from typing import Callable

import customtkinter as ctk

from client.ui import theme as T


class GroupDialog(ctk.CTkToplevel):
    def __init__(self, master, users: list[str], on_create: Callable[[str, list[str]], str | None]) -> None:
        super().__init__(master, fg_color=T.BG_APP)
        self.title("Yeni Grup Oluştur")
        self.geometry("400x520")
        self.minsize(360, 460)
        self._on_create = on_create
        self._vars: dict[str, ctk.BooleanVar] = {}

        card = ctk.CTkFrame(self, fg_color=T.BG_CARD, corner_radius=16, border_width=1, border_color=T.BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(5, weight=1)  # Sadece üye listesi esner, butonlar her zaman görünür

        ctk.CTkLabel(
            card, text="Yeni Grup Oluştur", font=ctk.CTkFont(size=18, weight="bold"), text_color=T.TEXT_PRIMARY
        ).grid(row=0, column=0, sticky="w", padx=20, pady=(18, 2))

        ctk.CTkLabel(
            card, text="Uçtan uca şifreli grup sohbeti başlatın", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY
        ).grid(row=1, column=0, sticky="w", padx=20, pady=(0, 12))

        ctk.CTkLabel(card, text="Grup Adı", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY).grid(
            row=2, column=0, sticky="w", padx=20, pady=(0, 4)
        )
        self.name = ctk.CTkEntry(
            card,
            height=38,
            corner_radius=10,
            fg_color=T.BG_INPUT,
            border_color=T.BORDER,
            placeholder_text="ör. Proje Ekibi",
        )
        self.name.grid(row=3, column=0, sticky="ew", padx=20)
        self.name.bind("<Return>", lambda _e: self._submit())

        ctk.CTkLabel(
            card, text="Üyeler (siz otomatik eklenirsiniz)", font=ctk.CTkFont(size=12), text_color=T.TEXT_SECONDARY
        ).grid(row=4, column=0, sticky="w", padx=20, pady=(12, 4))

        scroll = ctk.CTkScrollableFrame(
            card,
            fg_color=T.BG_INPUT,
            corner_radius=10,
            border_width=1,
            border_color=T.BORDER,
            scrollbar_button_color=T.SCROLLBAR,
            scrollbar_button_hover_color=T.SCROLLBAR_HOVER,
        )
        scroll.grid(row=5, column=0, sticky="nsew", padx=20)

        for u in users:
            var = ctk.BooleanVar(value=False)
            self._vars[u] = var
            ctk.CTkCheckBox(
                scroll,
                text=u,
                variable=var,
                fg_color=T.ACCENT,
                hover_color=T.ACCENT_HOVER,
                text_color=T.TEXT_PRIMARY,
                corner_radius=6,
            ).pack(anchor="w", padx=8, pady=5)

        if not users:
            ctk.CTkLabel(scroll, text="Eklenebilecek başka kullanıcı yok.", text_color=T.TEXT_MUTED).pack(pady=16)

        self.error = ctk.CTkLabel(card, text="", font=ctk.CTkFont(size=12), text_color=T.DANGER, wraplength=320)
        self.error.grid(row=6, column=0, sticky="ew", padx=20, pady=(6, 4))

        btns = ctk.CTkFrame(card, fg_color="transparent")
        btns.grid(row=7, column=0, sticky="ew", padx=20, pady=(4, 18))
        btns.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            btns,
            text="İptal",
            height=40,
            corner_radius=10,
            fg_color="transparent",
            border_width=1,
            border_color=T.BORDER,
            hover_color=T.BG_HOVER,
            text_color=T.TEXT_SECONDARY,
            command=self.destroy,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            btns,
            text="Grubu Oluştur",
            height=40,
            corner_radius=10,
            font=ctk.CTkFont(weight="bold"),
            fg_color=T.ACCENT,
            hover_color=T.ACCENT_HOVER,
            command=self._submit,
        ).grid(row=0, column=1, sticky="ew", padx=(6, 0))

        self.after(100, self._grab)

    def _grab(self) -> None:
        try:
            self.grab_set()
            self.name.focus()
        except Exception:
            pass

    def _submit(self) -> None:
        name = self.name.get().strip()
        members = [u for u, v in self._vars.items() if v.get()]
        if not name:
            self.error.configure(text="Grup adı gerekli.")
            return
        if not members:
            self.error.configure(text="En az bir üye seçin.")
            return
        err = self._on_create(name, members)
        if err:
            self.error.configure(text=err)
        else:
            self.destroy()
