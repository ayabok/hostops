#!/usr/bin/env bash
set -euo pipefail

DEFAULT_SERVER_URL="__HOSTOPS_DEFAULT_SERVER_URL__"
SERVER_URL=""
SERVER_URL_EXPLICIT=0
TOKEN=""
LISTEN_OVERRIDE=""
ALLOWED_IPS_OVERRIDE=""
CONSOLE_USER_OVERRIDE=""
PROXY_OVERRIDE=""
ARCH_OVERRIDE=""
CURL_TLS_FLAGS=()
INSECURE_SERVER_TLS=0

usage() {
  cat <<'EOF'
Usage:
  curl -fsSL <server_url>/install-agent.sh | sudo bash -s -- --token <ENROLLMENT_TOKEN> [options]

Options:
  --token <TOKEN>         Enrollment token issued by HostOps server (required)
  --server <URL>          HostOps server base URL (auto-filled when fetched from server)
  --proxy <URL>           Override HTTP/HTTPS proxy URL (e.g. http://proxy.local:8080)
  --arch <ARCH>           Override target binary arch (amd64, arm64, arm; default: auto from uname -m)
  --listen <ADDR>         Override agent listen address in direct mode (e.g. 0.0.0.0:9094)
  --allowed-ips <CIDRS>   Override comma-separated allowed server IPs/CIDRs in direct mode
  --console-user <USER>   Override remote console OS user
  --insecure, -k          Skip TLS verification when connecting to HostOps server
  --help, -h              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --token)
      TOKEN="${2:-}"
      shift 2
      ;;
    --server)
      SERVER_URL="${2:-}"
      SERVER_URL_EXPLICIT=1
      shift 2
      ;;
    --proxy)
      PROXY_OVERRIDE="${2:-}"
      shift 2
      ;;
    --arch)
      ARCH_OVERRIDE="${2:-}"
      shift 2
      ;;
    --listen)
      LISTEN_OVERRIDE="${2:-}"
      shift 2
      ;;
    --allowed-ips)
      ALLOWED_IPS_OVERRIDE="${2:-}"
      shift 2
      ;;
    --console-user)
      CONSOLE_USER_OVERRIDE="${2:-}"
      shift 2
      ;;
    --insecure|-k)
      CURL_TLS_FLAGS+=(-k)
      INSECURE_SERVER_TLS=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -z "$TOKEN" ]]; then
        TOKEN="$1"
        shift
      else
        echo "Unexpected argument: $1" >&2
        usage >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "$SERVER_URL" && "$DEFAULT_SERVER_URL" != "__HOSTOPS_DEFAULT_"*"SERVER_URL__" ]]; then
  SERVER_URL="$DEFAULT_SERVER_URL"
fi

if [[ -z "$TOKEN" ]]; then
  echo "Error: --token <ENROLLMENT_TOKEN> is required." >&2
  usage >&2
  exit 1
fi

if [[ -z "$SERVER_URL" ]]; then
  echo "Error: --server <URL> is required when running locally." >&2
  usage >&2
  exit 1
fi

SERVER_URL="${SERVER_URL%/}"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

for cmd in curl tar systemctl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Required command not found: $cmd" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

collect_ips_json() {
  local ips=()
  if command -v ip >/dev/null 2>&1; then
    while IFS= read -r addr; do
      addr="${addr%%/*}"
      if [[ -n "$addr" && "$addr" != 127.* && "$addr" != "::1" && "$addr" != fe80:* ]]; then
        ips+=("$addr")
      fi
    done < <(ip -o addr show scope global 2>/dev/null | awk '{print $4}')
  elif command -v hostname >/dev/null 2>&1; then
    for addr in $(hostname -I 2>/dev/null || true); do
      if [[ -n "$addr" && "$addr" != 127.* && "$addr" != "::1" ]]; then
        ips+=("$addr")
      fi
    done
  fi

  local out="["
  local first=1
  if [[ ${#ips[@]} -gt 0 ]]; then
    for ip in "${ips[@]}"; do
      if [[ $first -eq 0 ]]; then
        out+=","
      fi
      out+="\"$(json_escape "$ip")\""
      first=0
    done
  fi
  out+="]"
  printf '%s' "$out"
}

curl_auth() {
  local token="$1"
  shift
  local curl_args=(-fsSL)
  if [[ ${#CURL_TLS_FLAGS[@]} -gt 0 ]]; then
    curl_args+=("${CURL_TLS_FLAGS[@]}")
  fi
  if [[ -n "$PROXY_OVERRIDE" ]]; then
    curl_args+=(-x "$PROXY_OVERRIDE")
  fi
  printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${curl_args[@]}" -K - "$@"
}

detect_agent_arch() {
  local raw="${1:-$(uname -m)}"
  case "$raw" in
    x86_64|amd64)
      printf 'amd64'
      ;;
    aarch64|arm64)
      printf 'arm64'
      ;;
    armv7l|armv7|armv6l|armhf|arm)
      printf 'arm'
      ;;
    *)
      echo "Error: unsupported architecture '${raw}' (supported: amd64/x86_64, arm64/aarch64, arm/armv7l)." >&2
      return 1
      ;;
  esac
}

AGENT_ARCH="$(detect_agent_arch "$ARCH_OVERRIDE")"

echo "[1/5] Downloading hostops-agent binary (${AGENT_ARCH}) from ${SERVER_URL}..."
curl_auth "${TOKEN}" \
  -o "${TMP_DIR}/hostops-agent" \
  "${SERVER_URL}/api/v1/enroll/binary?arch=${AGENT_ARCH}"
install -m 0755 "${TMP_DIR}/hostops-agent" /usr/local/bin/hostops-agent

echo "[2/5] Fetching enrollment configuration and certificates..."
HOST_FQDN="$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "")"
IPS_JSON="$(collect_ips_json)"
REQ_BODY="{\"hostname\":\"$(json_escape "$HOST_FQDN")\",\"ips\":${IPS_JSON}}"

curl_auth "${TOKEN}" \
  -X POST \
  -H "Content-Type: application/json" \
  -d "$REQ_BODY" \
  -o "${TMP_DIR}/bundle.tar.gz" \
  "${SERVER_URL}/api/v1/enroll/bundle.tar.gz"

mkdir -p "${TMP_DIR}/bundle"
tar --no-same-owner --no-same-permissions -xzf "${TMP_DIR}/bundle.tar.gz" -C "${TMP_DIR}/bundle"

if [[ ! -f "${TMP_DIR}/bundle/install.env" ]]; then
  echo "Error: invalid enrollment bundle (install.env missing)" >&2
  exit 1
fi

read_existing_console_user() {
  local cfg="/etc/hostops-agent/config.yaml"
  [[ -f "$cfg" ]] || return 0
  awk '
    /^console:[[:space:]]*(#.*)?$/ { in_console=1; next }
    in_console && /^[^[:space:]#]/ { exit }
    in_console && /^[[:space:]]+user:[[:space:]]*/ {
      val=$0
      sub(/^[[:space:]]+user:[[:space:]]*/, "", val)
      sub(/[[:space:]]+#.*$/, "", val)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
      if ((val ~ /^".*"$/) || (val ~ /^\x27.*\x27$/)) {
        val=substr(val, 2, length(val)-2)
      }
      print val
      exit
    }
  ' "$cfg"
}

read_existing_console_allowed_users() {
  local cfg="/etc/hostops-agent/config.yaml"
  [[ -f "$cfg" ]] || return 0
  awk '
    function clean(v) {
      sub(/[[:space:]]+#.*$/, "", v)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
      if ((v ~ /^".*"$/) || (v ~ /^\x27.*\x27$/)) {
        v=substr(v, 2, length(v)-2)
      }
      return v
    }
    /^console:[[:space:]]*(#.*)?$/ { in_console=1; next }
    in_console && /^[^[:space:]#]/ { exit }
    in_console && /^[[:space:]]+allowed_users:[[:space:]]*/ {
      rest=$0
      sub(/^[[:space:]]+allowed_users:[[:space:]]*/, "", rest)
      sub(/[[:space:]]+#.*$/, "", rest)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
      if (rest ~ /^\[.*\]$/) {
        inner=substr(rest, 2, length(rest)-2)
        n=split(inner, arr, ",")
        for (i=1; i<=n; i++) {
          item=clean(arr[i])
          if (item != "") items[++cnt]=item
        }
        in_list=0
        next
      }
      in_list=1
      match($0, /^[[:space:]]*/)
      base_indent=RLENGTH
      next
    }
    in_console && in_list {
      if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*#/) next
      match($0, /^[[:space:]]*/)
      if (RLENGTH <= base_indent) {
        in_list=0
        next
      }
      if ($0 ~ /^[[:space:]]*-[[:space:]]*/) {
        item=$0
        sub(/^[[:space:]]*-[[:space:]]*/, "", item)
        item=clean(item)
        if (item != "") items[++cnt]=item
      }
    }
    END {
      out=""
      for (i=1; i<=cnt; i++) {
        out = (i == 1 ? items[i] : out "," items[i])
      }
      if (out != "") print out
    }
  ' "$cfg"
}

# shellcheck disable=SC1091
source "${TMP_DIR}/bundle/install.env"

CONNECTION_MODE="${HOSTOPS_CONNECTION_MODE:-direct}"
CONSOLE_USER="${CONSOLE_USER_OVERRIDE:-${HOSTOPS_CONSOLE_USER:-}}"
if [[ -z "$CONSOLE_USER" ]]; then
  CONSOLE_USER="$(read_existing_console_user)"
fi
EXISTING_CONSOLE_ALLOWED_USERS="$(read_existing_console_allowed_users)"
EFFECTIVE_PROXY="${PROXY_OVERRIDE:-${HOSTOPS_PROXY_URL:-}}"

mkdir -p /etc/hostops-agent

if [[ "$CONNECTION_MODE" == "reverse" ]]; then
  if [[ "$SERVER_URL_EXPLICIT" -eq 1 ]]; then
    EFFECTIVE_SERVER_URL="$SERVER_URL"
  else
    EFFECTIVE_SERVER_URL="${HOSTOPS_SERVER_URL:-$SERVER_URL}"
  fi
  if [[ -z "${HOSTOPS_HOST_ID:-}" ]]; then
    echo "Error: invalid enrollment bundle (HOSTOPS_HOST_ID missing for reverse mode)" >&2
    exit 1
  fi
  echo "[3/5] Configuring reverse connection mode to ${EFFECTIVE_SERVER_URL} (no listening port)..."
  rm -f /etc/hostops-agent/ca.crt /etc/hostops-agent/agent.crt /etc/hostops-agent/agent.key

  GEN_ARGS=(
    --gen-config
    --force
    --mode reverse
    --server-url "$EFFECTIVE_SERVER_URL"
    --host-id "$HOSTOPS_HOST_ID"
    --out /etc/hostops-agent/config.yaml
  )
  if [[ "$INSECURE_SERVER_TLS" -eq 1 ]]; then
    GEN_ARGS+=(--server-tls-verify=false)
  fi
  if [[ -n "$CONSOLE_USER" ]]; then
    GEN_ARGS+=(--console-user "$CONSOLE_USER")
  fi
  if [[ -n "$EXISTING_CONSOLE_ALLOWED_USERS" ]]; then
    GEN_ARGS+=(--console-allowed-users "$EXISTING_CONSOLE_ALLOWED_USERS")
  fi

  echo "[4/5] Generating /etc/hostops-agent/config.yaml and systemd unit..."
  HOSTOPS_API_TOKEN="$HOSTOPS_API_TOKEN" HOSTOPS_PROXY_URL="$EFFECTIVE_PROXY" \
    /usr/local/bin/hostops-agent "${GEN_ARGS[@]}"
else
  LISTEN_ADDR="${LISTEN_OVERRIDE:-$HOSTOPS_LISTEN_ADDR}"
  ALLOWED_IPS="${ALLOWED_IPS_OVERRIDE:-$HOSTOPS_ALLOWED_IPS}"

  GEN_ARGS=(
    --gen-config
    --force
    --listen "$LISTEN_ADDR"
    --allowed-ips "$ALLOWED_IPS"
    --out /etc/hostops-agent/config.yaml
  )

  if [[ -n "$CONSOLE_USER" ]]; then
    GEN_ARGS+=(--console-user "$CONSOLE_USER")
  fi
  if [[ -n "$EXISTING_CONSOLE_ALLOWED_USERS" ]]; then
    GEN_ARGS+=(--console-allowed-users "$EXISTING_CONSOLE_ALLOWED_USERS")
  fi

  if [[ -f "${TMP_DIR}/bundle/ca.crt" && -f "${TMP_DIR}/bundle/agent.crt" && -f "${TMP_DIR}/bundle/agent.key" ]]; then
    echo "[3/5] Installing CA certificate and host mTLS certificate..."
    install -m 0644 "${TMP_DIR}/bundle/ca.crt" /etc/hostops-agent/ca.crt
    install -m 0644 "${TMP_DIR}/bundle/agent.crt" /etc/hostops-agent/agent.crt
    install -m 0600 "${TMP_DIR}/bundle/agent.key" /etc/hostops-agent/agent.key
    GEN_ARGS+=(
      --tls
      --auto-self-signed=false
      --tls-cert /etc/hostops-agent/agent.crt
      --tls-key /etc/hostops-agent/agent.key
      --tls-ca /etc/hostops-agent/ca.crt
      --require-client-cert
    )
  else
    echo "[3/5] Root CA not active; configuring agent without mTLS..."
    if [[ "$HOSTOPS_TLS_ENABLED" == "true" ]]; then
      GEN_ARGS+=(--tls)
      if [[ "$HOSTOPS_AUTO_SELF_SIGNED" == "true" ]]; then
        GEN_ARGS+=(--auto-self-signed=true)
      else
        GEN_ARGS+=(--auto-self-signed=false)
      fi
    fi
  fi

  echo "[4/5] Generating /etc/hostops-agent/config.yaml and systemd unit..."
  HOSTOPS_API_TOKEN="$HOSTOPS_API_TOKEN" /usr/local/bin/hostops-agent "${GEN_ARGS[@]}"
fi

/usr/local/bin/hostops-agent --gen-service \
  --bin-path /usr/local/bin/hostops-agent \
  --config /etc/hostops-agent/config.yaml \
  --out /etc/systemd/system/hostops-agent.service \
  --force

systemctl daemon-reload
systemctl enable hostops-agent.service
systemctl restart hostops-agent.service

echo "[5/5] Notifying HostOps server of enrollment completion..."
curl_auth "${TOKEN}" \
  -X POST \
  "${SERVER_URL}/api/v1/enroll/complete"
echo ""
echo "HostOps agent installation completed."
