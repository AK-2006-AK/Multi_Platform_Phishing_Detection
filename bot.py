import os
import tempfile
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters
from detection_engine import analyze_payload, decode_qr_from_image
from database.db import init_db, log_scan

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "8914940526:AAFX_-p6YQ7NNA43XdUnS65TPOViilz72TA")

async def start_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "🛡️ *PhishGuard AI Bot Online*\n\n"
        "Send me any:\n"
        "• Suspicious URL / Link\n"
        "• SMS / WhatsApp / Email text\n"
        "• QR Code or Screenshot image\n\n"
        "I will analyze it across our 4-Layer Threat Engine and sync results live to the web dashboard.",
        parse_mode="Markdown"
    )

def format_reply(result: dict, extra_note: str = "") -> str:
    icon = {"Safe": "🟢", "Suspicious": "🟡", "Malicious": "🔴"}.get(result["verdict"], "⚪")
    reasons_txt = "\n".join(f"• {r}" for r in result["reasons"])
    note_line = f"{extra_note}\n" if extra_note else ""
    return (
        f"{icon} *Verdict:* {result['verdict']} (`{result['risk_score']}%`)\n"
        f"📂 *Classification:* {result['source_type']}\n"
        f"{note_line}\n"
        f"*Analysis Details:*\n{reasons_txt}"
    )

async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message
    if not msg or not msg.text:
        return
    user = msg.from_user.username or msg.from_user.first_name or "Telegram_User"
    result = analyze_payload(payload=msg.text, platform="Telegram")
    log_scan("Telegram", user, result["source_type"], result["risk_score"], result["verdict"], msg.text)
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
            await msg.reply_text(format_reply(result, f"🔍 *Decoded QR:* `{qr_data}`"), parse_mode="Markdown")
        else:
            result = analyze_payload(payload=caption, platform="Telegram", is_qr=False, is_image=True)
            log_scan("Telegram", user, "Image / Media", result["risk_score"], result["verdict"], caption or "[Image Media]")
            await msg.reply_text(format_reply(result, "🖼️ *Note:* No QR code detected; scanned caption/media."), parse_mode="Markdown")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

def main():
    init_db()
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start_cmd))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text))
    app.add_handler(MessageHandler(filters.PHOTO, handle_photo))
    print("Telegram Bot : @ak_cypher_bot [ONLINE] -> Synced to database/phishguard.db")
    app.run_polling()

if __name__ == "__main__":
    main()