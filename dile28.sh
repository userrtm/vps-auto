#!/usr/bin/env bash
set -Eeuo pipefail

# Prevent interactive apt and needrestart prompts in background installs.
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_SUSPEND=1

VERSION="v2.8.4"
CHAT_ID="1867937414"
WORKER_CHAT_ID="7684390108"
SCRIPT_URL="https://raw.githubusercontent.com/userrtm/vps-auto/main/dile28.sh"
ATTEMPT="${ATTEMPT:-1}"
JOB_ID="$(date +%s)-$RANDOM"
PANEL_URL=""
TOKEN_FILE="/root/.userrtm-vps-auto-token"
BOT_TOKEN="8396973987:AAGsD2r4iRO3RJNFugE1HRpgAxhbnS0V-Qc"
TEMPLATE_URL="https://raw.githubusercontent.com/userrtm/vps-auto/main/dile28.json"
OUTPUT_NAME="UserrTM-$(date +%s)-$$-$RANDOM.json"
OUTPUT_FILE="/root/$OUTPUT_NAME"
STEP="preflight"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: script root olarak calistirilmali." >&2
  exit 1
fi

if [[ -n "${BOT_TOKEN:-}" ]]; then
  BOT_TOKEN="${BOT_TOKEN}"
elif [[ -r "$TOKEN_FILE" ]]; then
  IFS= read -r BOT_TOKEN < "$TOKEN_FILE" || true
fi
if [[ -z "$BOT_TOKEN" ]]; then
  echo "ERROR: Telegram tokeni bulunamadi. Yeni tokeni $TOKEN_FILE dosyasina koyun (chmod 600)." >&2
  exit 1
fi
if [[ ! "$BOT_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]]; then
  echo "ERROR: Telegram token formati hatali." >&2
  exit 1
fi

trap 'handle_error "$?"' ERR

curl_retry() {
  curl --fail --silent --show-error --location \
    --retry 5 --retry-all-errors --retry-delay 2 \
    --connect-timeout 15 --max-time 120 "$@"
}



telegram_post() {
  local method="$1"; shift
  curl --fail --silent --show-error --connect-timeout 15 --max-time 180 \
    "$@" "https://api.telegram.org/bot${BOT_TOKEN}/${method}" >/dev/null
}

make_keyboard() {
  local action="$1"
  python3 - "${JOB_ID}" "$action" <<'PY'
import json, sys
job, action = sys.argv[1:]
if action == "retry":
    rows = [[{"text": "🔄 Yeniden indirip çalıştır", "callback_data": f"ut:{job}:retry"}]]
else:
    rows = [[{"text": "🖥 X-ui panelini gönder", "callback_data": f"ut:{job}:panel"}]]
print(json.dumps({"inline_keyboard": rows}, ensure_ascii=False))
PY
}

wait_for_action() {
  local offset=0 deadline=$((SECONDS + 21600)) response parsed
  while (( SECONDS < deadline )); do
    response="$(curl --silent --show-error --connect-timeout 15 --max-time 40 --get \
      --data-urlencode "offset=$offset" \
      --data-urlencode "timeout=25" \
      --data-urlencode 'allowed_updates=["callback_query"]' \
      "https://api.telegram.org/bot${BOT_TOKEN}/getUpdates" 2>/dev/null)" || { sleep 3; continue; }
    parsed="$(python3 - "$response" "$offset" "${JOB_ID}" "${CHAT_ID}" <<'PY'
import json, sys
raw, previous, job, chat = sys.argv[1:]
try:
    obj = json.loads(raw)
except Exception:
    print(previous + "\t\t")
    raise SystemExit
updates = obj.get("result", []) if obj.get("ok") else []
next_offset = int(previous)
found = ""
for update in updates:
    next_offset = max(next_offset, int(update.get("update_id", 0)) + 1)
    query = update.get("callback_query") or {}
    message = query.get("message") or {}
    if str((message.get("chat") or {}).get("id")) != chat:
        continue
    data = query.get("data", "")
    prefix = f"ut:{job}:"
    if data.startswith(prefix) and data[len(prefix):] in ("retry", "panel"):
        found = f"{query.get('id', '')}\t{data[len(prefix):]}"
        break
print(f"{next_offset}\t{found}")
PY
)" || { sleep 3; continue; }
    IFS=$'\t' read -r offset query_id action <<< "$parsed"
    if [[ -n "$action" ]]; then
      telegram_post answerCallbackQuery -F "callback_query_id=$query_id" -F "text=Alındı" || true
      printf '%s\n' "$action"
      return 0
    fi
  done
  printf '%s\n' timeout
}

handle_error() {
  local rc="$1" action markup retry_file retry_rc message
  set +e
  trap - ERR
  echo "ERROR: $STEP adiminda hata (kod: $rc)." >&2
  if (( ATTEMPT < 2 )); then
    message="❌ Kurulumda hata oluştu: $STEP. Betiği yeniden indirip çalıştırayım mı?"
    markup="$(make_keyboard retry)"
    telegram_post sendMessage -F "chat_id=$CHAT_ID" -F "text=$message" -F "reply_markup=$markup" || { echo "Telegram hata bildirimi gönderilemedi." >&2; exit "$rc"; }
    action="$(wait_for_action)"
    if [[ "$action" == retry ]]; then
      retry_file="$(mktemp)"
      if curl_retry "$SCRIPT_URL" -o "$retry_file" && [[ -s "$retry_file" ]]; then
        ATTEMPT=2 bash "$retry_file"
        retry_rc=$?
        rm -f "$retry_file"
        exit "$retry_rc"
      fi
      rm -f "$retry_file"
      echo "Betiği yeniden indirmek başarısız oldu." >&2
      ATTEMPT=2
      handle_error "$rc"
    fi
    exit "$rc"
  fi

  if [[ -n "$PANEL_URL" ]]; then
    message="❌ Yeniden deneme de başarısız oldu. X-ui panel bilgilerini gönderebilirim."
    markup="$(make_keyboard panel)"
    telegram_post sendMessage -F "chat_id=$CHAT_ID" -F "text=$message" -F "reply_markup=$markup" || { echo "Telegram hata bildirimi gönderilemedi." >&2; exit "$rc"; }
    action="$(wait_for_action)"
    if [[ "$action" == panel ]]; then
      message="X-ui panel\nURL: $PANEL_URL\nKullanıcı: obi\nŞifre: obi"
      telegram_post sendMessage -F "chat_id=$CHAT_ID" -F "text=$message" || true
    fi
  else
    message="❌ Yeniden deneme de başarısız oldu. X-ui panel adresi oluşmadığı için panel bilgisi gönderilemiyor."
    telegram_post sendMessage -F "chat_id=$CHAT_ID" -F "text=$message" || true
  fi
  exit "$rc"
}

TMP_JSON="$(mktemp)"
TMP_INSTALL="$(mktemp)"
TMP_OUTPUT=""
cleanup() {
  rm -f "$TMP_JSON" "$TMP_INSTALL"
  [[ -z "$TMP_OUTPUT" ]] || rm -f "$TMP_OUTPUT"
}
trap cleanup EXIT

STEP="JSON sablonini indirme ve dogrulama"
echo "[1/7] JSON sablonu kontrol ediliyor..."
curl_retry "$TEMPLATE_URL" -o "$TMP_JSON"
python3 - "$TMP_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data.get("panels"), list) or not data["panels"] or not isinstance(data["panels"][0], dict):
    raise SystemExit("ERROR: JSON icinde panels[0] yok veya formati hatali.")
PY

STEP="3x-ui kurulum dosyasini indirme"
echo "[2/7] 3x-ui $VERSION kurulum dosyasi indiriliyor..."
curl_retry "https://raw.githubusercontent.com/MHSanaei/3x-ui/$VERSION/install.sh" -o "$TMP_INSTALL"
[[ -s "$TMP_INSTALL" ]]

STEP="3x-ui kurulumu"
echo "[3/7] 3x-ui $VERSION kuruluyor..."
export VERSION
printf "\n\n\n\n" | bash "$TMP_INSTALL" "$VERSION"

STEP="panel ayarlari"
echo "[4/7] Panel ayarlari yapiliyor..."
printf "7\ny\nobi\nobi\ny\ny\n" | x-ui

STEP="panel bilgilerini okuma"
echo "[5/7] Panel bilgileri okunuyor..."
DB="/etc/x-ui/x-ui.db"
if [[ ! -f "$DB" ]]; then
  echo "ERROR: $DB bulunamadi." >&2
  false
fi
if ! command -v sqlite3 >/dev/null 2>&1; then
  apt-get update
  apt-get install -y sqlite3
fi

get_setting() {
  sqlite3 "$DB" "SELECT value FROM settings WHERE key='$1' LIMIT 1;" 2>/dev/null || true
}
PORT="$(get_setting webPort)"
BASE_PATH="$(get_setting webBasePath)"
if [[ -z "$PORT" ]]; then
  echo "ERROR: x-ui webPort okunamadi." >&2
  false
fi
if [[ -n "$BASE_PATH" ]]; then
  BASE_PATH="/${BASE_PATH#/}"
  BASE_PATH="${BASE_PATH%/}/"
else
  BASE_PATH="/"
fi

PUBLIC_IP="$(curl_retry -4 --max-time 15 https://api.ipify.org || true)"
if [[ -z "$PUBLIC_IP" ]]; then
  PUBLIC_IP="$(curl_retry -4 --max-time 15 https://ifconfig.me/ip || true)"
fi
if [[ -z "$PUBLIC_IP" ]]; then
  echo "ERROR: VPS public IP bulunamadi." >&2
  false
fi
PANEL_URL="http://${PUBLIC_IP}:${PORT}${BASE_PATH}"
echo "Panel: $PANEL_URL"

STEP="JSON olusturma"
echo "[6/7] JSON hazirlaniyor..."
TMP_OUTPUT="$(mktemp "/root/.${OUTPUT_NAME}.XXXXXX")"
python3 - "$TMP_JSON" "$PANEL_URL" "$TMP_OUTPUT" <<'PY'
import json, sys
source, panel_url, destination = sys.argv[1:]
with open(source, "r", encoding="utf-8") as f:
    data = json.load(f)
data["panels"][0]["ip"] = panel_url
with open(destination, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
chmod 600 "$TMP_OUTPUT"
mv -f "$TMP_OUTPUT" "/root/$OUTPUT_NAME"
TMP_OUTPUT=""

STEP="Telegram dosya gonderimi"
echo "[7/7] Dosya Telegram'a gonderiliyor..."
CAPTION="✅ Yeni VPS hazir
Panel: $PANEL_URL
Kullanici: obi
Dosya: $OUTPUT_NAME"
RESP="$(curl --silent --show-error --connect-timeout 15 --max-time 180 \
  -w '\n%{http_code}' \
  -F "chat_id=$CHAT_ID" \
  -F "caption=$CAPTION" \
  -F "document=@/root/$OUTPUT_NAME" \
  "https://api.telegram.org/bot${BOT_TOKEN}/sendDocument")"
HTTP_CODE="${RESP##*$'\n'}"
BODY="${RESP%$'\n'*}"
if [[ "$HTTP_CODE" != "200" ]] || ! python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ok") is True else 1)' <<< "$BODY"; then
  echo "ERROR: Telegram gonderimi basarisiz (HTTP $HTTP_CODE). JSON sunucuda /root/$OUTPUT_NAME konuminda kaldi." >&2
  echo "$BODY" >&2
  false
fi

STAFF_RESP="$(curl --silent --show-error --connect-timeout 15 --max-time 180 \
  -w '\n%{http_code}' \
  -F "chat_id=$WORKER_CHAT_ID" \
  -F "caption=$CAPTION" \
  -F "document=@/root/$OUTPUT_NAME" \
  "https://api.telegram.org/bot${BOT_TOKEN}/sendDocument" || true)"
STAFF_HTTP_CODE="${STAFF_RESP##*$'\n'}"
STAFF_BODY="${STAFF_RESP%$'\n'*}"
if [[ "$STAFF_HTTP_CODE" != "200" ]] || ! python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ok") is True else 1)' <<< "$STAFF_BODY"; then
  echo "UYARI: JSON dosyasi calisanin Telegram hesabina gonderilemedi." >&2
  telegram_post sendMessage -F "chat_id=$CHAT_ID" -F "text=⚠️ JSON çalışan Telegram hesabına gönderilemedi. Çalışanın botu açıp /start komutunu çalıştırdığını kontrol et." || true
else
  echo "JSON dosyasi calisanin Telegram hesabina gonderildi."
fi
echo "TAMAMLANDI: $OUTPUT_NAME Telegram'a gonderildi."
echo "Panel: $PANEL_URL"
echo "Kullanici: obi | Sifre: obi"
