"""Modern koyu tema renk paleti (Discord / Telegram Desktop esintili)."""

from __future__ import annotations

# Arka plan katmanları
BG_APP = "#0B1120"         # Ana sohbet arka planı (derin gece mavisi)
BG_SIDEBAR = "#111827"     # Sol panel
BG_CARD = "#162032"        # Üst bar / kartlar / giriş kutusu
BG_INPUT = "#0F172A"       # Metin girişi
BG_HOVER = "#1E293B"       # Liste öğesi hover
BG_ACTIVE = "#1E3A8A"      # Seçili sohbet arka planı
BG_ACTIVE_BORDER = "#3B82F6"
BG_PILL = "#1E293B"        # Bilgi bandı / rozet

# Mesaj baloncukları
BUBBLE_ME = "#2563EB"      # Gönderilen mesaj (canlı mavi)
BUBBLE_OTHER = "#1E293B"   # Gelen mesaj
BUBBLE_SYS = "#292012"     # Sistem / uyarı

# Vurgu & Durum renkleri
ACCENT = "#3B82F6"
ACCENT_HOVER = "#2563EB"
SUCCESS = "#22C55E"        # Çevrimiçi noktası / E2EE
SUCCESS_BG = "#0F291E"
OFFLINE = "#64748B"        # Çevrimdışı noktası
WARNING = "#F59E0B"
DANGER = "#EF4444"
DANGER_HOVER = "#DC2626"

# Metin & Kenarlık
TEXT_PRIMARY = "#F8FAFC"
TEXT_SECONDARY = "#94A3B8"
TEXT_MUTED = "#64748B"
BORDER = "#1F2D42"
SCROLLBAR = "#1E293B"
SCROLLBAR_HOVER = "#334155"

AVATAR_COLORS = [
    "#2563EB", "#7C3AED", "#DB2777", "#059669",
    "#D97706", "#0891B2", "#4F46E5", "#E11D48",
]


def avatar_color(name: str) -> str:
    idx = sum(ord(c) for c in name) % len(AVATAR_COLORS)
    return AVATAR_COLORS[idx]
