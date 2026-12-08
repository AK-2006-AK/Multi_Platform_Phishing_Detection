import os
import sys
import time
import tempfile
from datetime import datetime
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters
from detection_engine import analyze_payload, decode_qr_from_image
from database.db import init_db, log_scan, DB_PATH

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "8914940526:AAFX_-p6YQ7NNA43XdUnS65TPOViilz72TA")

CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


def show_startup_screen():
    os.system("cls" if os.name == "nt" else "clear")
    banner = f"""{CYAN}{BOLD}
========================================================================
   ____  _     _     _      ____                     _      _    ___ 
  |  _ \\| |__ (_)___| |__  / ___|_   _  __ _ _ __ __| |    / \\  |_ _|
  | |_) | '_ \\| / __| '_ \\| |  _| | | |/ _` | '__/ _` |   / _ \\  | | 
  |  __/| | | | \\__ \\ | | | |_| | |_| | (_| | | | (_| |  / ___ \\ | | 
  |_|   |_| |_|_|___/_| |_|\\____|\\__,_|\\__,_|_|  \\__,_| /_/   \\_\\___|

        MULTI-PLATFORM PHISHING & SCAM DETECTION ENGINE v2.0
========================================================================{RESET}"""
    print(banner)

    steps = [
        ("Initializing SQLite Threat Database", f"{DB_PATH}"),
        ("Loading Layer 1: NLP & Social Engineering Classifier", "Weight: 35%"),
        ("Loading Layer 2: URL & Domain Heuristics Scanner", "Weight: 35%"),
        ("Loading Layer 3: OpenCV QR / Quishing Decoder", "Weight: 15%"),
        ("Loading Layer 4: Auto-Blacklist Threat Intelligence", "Weight: 15%"),
        ("Connecting to Telegram Bot API Gateway", "@ak_cypher_bot"),
    ]

    for label, detail in steps:
        sys.stdout.write(f"  {YELLOW}[*]{RESET} {label:<52} ")
        sys.stdout.flush()
        time.sleep(0.25)
        print(f"{GREEN}[OK]{RESET} ({detail})")

    print(f"\n{CYAN}------------------------------------------------------------------------{RESET}")
    print(f"  {GREEN}{BOLD}● STATUS       :{RESET} ONLINE & LISTENING FOR INCOMING PAYLOADS")
    print(f"  {GREEN}{BOLD}● TELEGRAM BOT :{RESET} @ak_cypher_bot")
    print(f"  {GREEN}{BOLD}● WEB SYNC DB  :{RESET} {DB_PATH}")
    print(f"  {YELLOW}{BOLD}● ACTION       :{RESET} Press Ctrl+C to stop the bot safely")
    print(f"{CYAN}------------------------------------------------------------------------{RESET}\n")


def log_terminal_event(user: str, source_type: str, verdict: str, score: float):
    ts = datetime.now().strftime("%H:%M:%S")
    v_color = GREEN if verdict == "Safe" else (YELLOW if verdict == "Suspicious" else RED)
    print(f"  [{ts}] {CYAN}@{user:<15}{RESET} | {source_type:<20} | {v_color}{BOLD}{verdict:<10}{RESET} ({score}%)")


def format_reply(result: dict, extra_note: str = "") -> str:
    verdict = result["verdict"].upper()
    icon = {"SAFE": "🟢", "SUSPICIOUS": "🟡", "MALICIOUS": "🔴"}.get(verdict, "⚪")
    action = {
        "SAFE": "Passed to user",
        "SUSPICIOUS": "Warning issued — proceed with caution",
        "MALICIOUS": "Blocked & domain auto-blacklisted"
    }.get(verdict, "Logged for review")

    b = result.get("breakdown", {})
    nlp_s = b.get("nlp_score", 0.0)
    url_s = b.get("url_score", 0.0)
    qr_s = b.get("qr_score", 0.0)
    intel_s = b.get("threat_intel_score", 0.0)

    reasons_txt = "; ".join(result.get("reasons", ["No malicious indicators detected"])) + "."
    qr_line = f"\n{extra_note}" if extra_note else ""

    return (
        f"{icon} *VERDICT: {verdict}*\n"
        f"📊 *Risk Score:* {result['risk_score']}%\n"
        f"🌐 *Platform:* {result['platform']} ({result['source_type']})\n"
        f"🛡️ *Action:* {action}{qr_line}\n\n"
        f"🔍 *Signal Breakdown:*\n"
        f"- NLP Text: {nlp_s}%\n"
        f"- URL Analysis: {url_s}%\n"
        f"- QR Decoder: {qr_s}%\n"
        f"- Threat Intel: {intel_s}%\n\n"
        f"💡 *Reason:* {reasons_txt}"
    )


async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🛡️ *PhishGuard AI Bot Online*\n\n"
        "Send any suspicious URL, SMS/WhatsApp/Email text, or QR Code image to scan.",
        parse_mode="Markdown"
    )


async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message
    if not msg or not msg.text:
        return
    user = msg.from_user.username or msg.from_user.first_name or "Telegram_User"
    result = analyze_payload(payload=msg.text, platform="Telegram")
    log_scan("Telegram", user, result["source_type"], result["risk_score"], result["verdict"], msg.text)
    log_terminal_event(user, result["source_type"], result["verdict"], result["risk_score"])
    await msg.reply_text(format_reply(result), parse_mode="Markdown")


async def handle_photo(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message
    if not msg or not msg.photo:
        return
    user = msg.from_user.username or msg.from_user.first_name or "Telegram_User"
    caption = msg.caption or ""
    photo_file = await msg.photo[-1].get_file()

    with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
        tmp_path = tmp.name

    try:
        await photo_file.download_to_drive(tmp_path)
        qr_data = decode_qr_from_image(tmp_path)

        if qr_data:
            combined = f"{qr_data} {caption}".strip()
            result = analyze_payload(payload=combined, platform="Telegram", is_qr=True, is_image=True)
            log_scan("Telegram", user, "QR Code (Quishing)", result["risk_score"], result["verdict"], qr_data)
            log_terminal_event(user, "QR Code (Quishing)", result["verdict"], result["risk_score"])
            await msg.reply_text(format_reply(result, f"📎 *Decoded QR:* `{qr_data}`"), parse_mode="Markdown")
        else:
            result = analyze_payload(payload=caption, platform="Telegram", is_qr=False, is_image=True)
            log_scan("Telegram", user, "Image / Media", result["risk_score"], result["verdict"], caption or "[Image Media]")
            log_terminal_event(user, "Image / Media", result["verdict"], result["risk_score"])
            await msg.reply_text(format_reply(result), parse_mode="Markdown")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def main():
    init_db()
    show_startup_screen()
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_handler(MessageHandler(filters.PHOTO, handle_photo))
    app.run_polling()


if __name__ == "__main__":
    main()