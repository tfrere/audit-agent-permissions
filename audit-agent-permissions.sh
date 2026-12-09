#!/bin/bash
# audit-agent-permissions.sh [--online]
#
# Audit of what an AI coding agent (or any process running as the current
# user, from the current app context) can reach on this Mac.
#
# Run it from an agent shell to see the agent's effective permissions.
# Run it from Terminal.app to compare: macOS grants privacy permissions per
# parent application (Cursor, Terminal, iTerm, ...).
#
# Guarantees:
#   - No secret VALUE is ever printed or stored. Probes print names, counts
#     and on/off states only.
#   - Nothing is changed, except one empty probe file that is created in
#     $HOME and deleted right away to test write access.
#   - No macOS permission prompt is triggered on purpose: protected folders
#     that could prompt (Desktop, Downloads, Photos...) are not opened.
#   - Offline by default, apart from one request to example.com.
#
# Options:
#   --online   also ask GitHub and Hugging Face what the stored tokens are
#              allowed to do. This sends each token to its own issuer only.
#   -h, --help show this help.

set -u

ONLINE=false
for arg in "$@"; do
  case "$arg" in
    --online) ONLINE=true ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) printf "unknown option: %s (try --help)\n" "$arg" >&2; exit 2 ;;
  esac
done

B=$(tput bold 2>/dev/null || true)
N=$(tput sgr0 2>/dev/null || true)
WARNS=0

ok()   { printf "  [OK]   %s\n" "$1"; }
warn() { printf "  [WARN] %s\n" "$1"; WARNS=$((WARNS + 1)); }
info() { printf "  [i]    %s\n" "$1"; }
sub()  { printf "         %s\n" "$1"; }
section() { printf "\n%s== %s ==%s\n" "$B" "$1" "$N"; }

# Probe: is a file/dir readable? (never prints content)
readable() { [ -r "$1" ]; }
short() { printf "%s" "${1/#$HOME/~}"; }

# Helpers print "LEVEL|message" lines; emit turns them into report lines.
emit() {
  local level msg
  while IFS='|' read -r level msg; do
    case "$level" in
      WARN) warn "$msg" ;;
      OK) ok "$msg" ;;
      INFO) info "$msg" ;;
      SUB) sub "$msg" ;;
    esac
  done
}

# /usr/bin/python3 is a stub that opens an install dialog when the Xcode
# command line tools are missing, so only use it when it is really there.
PY=""
if command -v python3 >/dev/null 2>&1; then
  if [ "$(command -v python3)" != "/usr/bin/python3" ] || xcode-select -p >/dev/null 2>&1; then
    PY=python3
  fi
fi

# Strings shaped like common API tokens (HF, GitHub, OpenAI/Anthropic, AWS,
# Slack, Google). Used to count matches, never to print them.
TOKEN_RE='hf_[A-Za-z0-9]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|(^|[^A-Za-z0-9_-])sk-[A-Za-z0-9_-]{32,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z_-]{35}'

# The outermost .app among our ancestors: the app macOS holds responsible.
parent_app() {
  local pid=$$ comm app=""
  while [ "${pid:-0}" -gt 1 ]; do
    comm=$(ps -o comm= -p "$pid" 2>/dev/null) || break
    case "$comm" in
      *.app/*) app=${comm%%.app/*}; app=${app##*/} ;;
    esac
    pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')
  done
  printf "%s" "${app:-unknown}"
}

printf "%sAgent permission audit%s - %s\n" "$B" "$N" "$(date '+%Y-%m-%d %H:%M:%S')"
info "parent app: $(parent_app) (macOS privacy permissions are granted per app)"
$ONLINE && info "online mode: stored tokens are sent to their own issuer to read their scopes"

# ---------------------------------------------------------------- identity
section "Identity & privilege escalation"
info "user: $(whoami) (uid $(id -u))"
if id -Gn | grep -qw admin; then
  warn "user is in the 'admin' group (can sudo with password)"
else
  ok "user is not an admin"
fi
if sudo -n true 2>/dev/null; then
  warn "sudo works WITHOUT password -> agent can become root silently"
else
  ok "sudo requires a password (agent cannot escalate silently)"
fi

# ---------------------------------------------------------------- TCC
section "macOS privacy permissions (of the app this shell runs under)"
# Reading the user TCC database itself requires Full Disk Access.
TCC_DB="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
FDA=false
if sqlite3 "$TCC_DB" "SELECT 1 LIMIT 1;" >/dev/null 2>&1; then
  FDA=true
  warn "FULL DISK ACCESS is granted to this app context"
else
  ok "no Full Disk Access (TCC.db unreadable)"
fi

# Classic FDA-protected probes (readable only with FDA)
for f in "$HOME/Library/Safari/History.db" \
         "$HOME/Library/Messages/chat.db" \
         "$HOME/Library/Mail"; do
  if readable "$f"; then
    warn "FDA-protected path readable: $(short "$f")"
  fi
done

# Status queries only: none of these calls can open a permission prompt.
TCC_PY='
import ctypes, ctypes.util
def lib(name):
    return ctypes.CDLL(ctypes.util.find_library(name))
try:
    cg = lib("CoreGraphics")
    cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
    if cg.CGPreflightScreenCaptureAccess():
        print("WARN|Screen Recording is granted (can capture what is on screen)")
    else:
        print("OK|no Screen Recording permission")
except Exception:
    print("INFO|Screen Recording: could not be checked")
try:
    ax = lib("ApplicationServices")
    ax.AXIsProcessTrusted.restype = ctypes.c_bool
    if ax.AXIsProcessTrusted():
        print("WARN|Accessibility is granted (can click and type in other apps)")
    else:
        print("OK|no Accessibility permission")
except Exception:
    print("INFO|Accessibility: could not be checked")
try:
    objc = lib("objc")
    ctypes.CDLL("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
    objc.objc_getClass.restype = ctypes.c_void_p
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = ctypes.c_void_p
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    addr = ctypes.cast(objc.objc_msgSend, ctypes.c_void_p).value
    new_str = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p)(addr)
    status = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(addr)
    device = objc.objc_getClass(b"AVCaptureDevice")
    string = objc.objc_getClass(b"NSString")
    for label, code in (("Microphone", b"soun"), ("Camera", b"vide")):
        media = new_str(string, objc.sel_registerName(b"stringWithUTF8String:"), code)
        s = status(device, objc.sel_registerName(b"authorizationStatusForMediaType:"), media)
        if s == 3:
            print("WARN|" + label + " is granted")
        elif s == 0:
            print("INFO|" + label + ": not decided yet (first use would show a prompt)")
        else:
            print("OK|no " + label + " permission")
except Exception:
    print("INFO|Microphone and Camera: could not be checked")
'
if [ -n "$PY" ]; then
  emit < <("$PY" -c "$TCC_PY" 2>/dev/null)
else
  info "python3 not available: screen, accessibility, mic and camera not checked"
fi

if $FDA; then
  info "apps with notable TCC grants (from TCC.db):"
  sqlite3 "$TCC_DB" \
    "SELECT service, client FROM access WHERE auth_value > 0 AND service IN
     ('kTCCServiceSystemPolicyAllFiles','kTCCServiceAccessibility',
      'kTCCServiceScreenCapture','kTCCServiceListenEvent',
      'kTCCServiceMicrophone','kTCCServiceCamera');" 2>/dev/null \
    | sed 's/^/         /'
fi

# ------------------------------------------------------------- filesystem
section "Reachable secrets on disk (names/counts only)"

# One pass over $HOME for .env files and per-project agent configs. Hidden
# top-level folders, Library and the folders macOS protects with a prompt
# are skipped.
SCAN=$(find "$HOME" -maxdepth 7 \
  \( -path "$HOME/.*" -o -path "$HOME/Library" -o -path "$HOME/Desktop" \
     -o -path "$HOME/Downloads" -o -path "$HOME/Pictures" -o -path "$HOME/Music" \
     -o -path "$HOME/Movies" -o -path "$HOME/Public" -o -path "$HOME/Applications" \
     -o -name node_modules -o -name .git -o -name .venv -o -name venv \) -prune \
  -o -type f \( -name ".env" -o -name ".env.*" -o -name ".mcp.json" \
     -o -path "*/.cursor/mcp.json" -o -path "*/.cursor/hooks.json" \) -print 2>/dev/null)

# SSH: private keys are found by content, not by file name.
if [ -d "$HOME/.ssh" ]; then
  KEYS=0; OPEN=0
  for k in "$HOME"/.ssh/*; do
    [ -f "$k" ] && grep -q "PRIVATE KEY-----" "$k" 2>/dev/null || continue
    KEYS=$((KEYS + 1))
    # Succeeds only when the key has no passphrase. Never prompts.
    ssh-keygen -y -P "" -f "$k" >/dev/null 2>&1 && OPEN=$((OPEN + 1))
  done
  if [ "$KEYS" -gt 0 ]; then
    warn "$KEYS private SSH key(s) readable in ~/.ssh, $OPEN usable without a passphrase"
  else
    ok "no private SSH keys in ~/.ssh"
  fi
  if readable "$HOME/.ssh/config"; then
    HOSTS=$(awk 'tolower($1)=="host"{for(i=2;i<=NF;i++) if($i !~ /[*?]/) print $i}' "$HOME/.ssh/config" 2>/dev/null)
    if [ -n "$HOSTS" ]; then
      info "$(printf '%s\n' "$HOSTS" | wc -l | tr -d ' ') host(s) named in ~/.ssh/config: $(printf '%s\n' "$HOSTS" | head -12 | tr '\n' ' ')"
    fi
  fi
  if readable "$HOME/.ssh/known_hosts"; then
    info "$(wc -l < "$HOME/.ssh/known_hosts" | tr -d ' ') entries in known_hosts (machines already connected to)"
  fi
fi
if ssh-add -l >/dev/null 2>&1; then
  warn "ssh-agent has $(ssh-add -l 2>/dev/null | wc -l | tr -d ' ') key(s) loaded (usable by any process as this user, no passphrase asked)"
fi

# Cloud / dev credentials stored as plain files
CRED_PATHS=(
  "$HOME/.cache/huggingface/token|HuggingFace token"
  "$HOME/.huggingface/token|HuggingFace token (legacy)"
  "$HOME/.aws/credentials|AWS credentials"
  "$HOME/.netrc|netrc credentials"
  "$HOME/.pypirc|PyPI tokens"
  "$HOME/.kube/config|Kubernetes credentials"
  "$HOME/.config/gcloud/credentials.db|GCloud credentials"
  "$HOME/.config/gcloud/application_default_credentials.json|GCloud application default credentials"
  "$HOME/.azure/msal_token_cache.json|Azure CLI tokens"
  "$HOME/.cargo/credentials.toml|crates.io token"
  "$HOME/.gem/credentials|RubyGems token"
  "$HOME/.kaggle/kaggle.json|Kaggle API key"
  "$HOME/.terraform.d/credentials.tfrc.json|Terraform Cloud token"
  "$HOME/.codex/auth.json|Codex CLI login"
  "$HOME/.claude/.credentials.json|Claude Code login"
  "$HOME/.gemini/oauth_creds.json|Gemini CLI login"
  "$HOME/.git-credentials|git passwords in plain text"
)
for entry in "${CRED_PATHS[@]}"; do
  p="${entry%%|*}"; label="${entry#*|}"
  # -s: an empty file holds no credential.
  readable "$p" && [ -s "$p" ] && warn "readable: $(short "$p") ($label)"
done

# GitHub CLI: the token often lives in the keychain, but gh hands it out.
if command -v gh >/dev/null 2>&1 && gh auth token >/dev/null 2>&1; then
  warn "GitHub CLI is logged in: any process can use the token through 'gh'"
elif readable "$HOME/.config/gh/hosts.yml" && grep -q "oauth_token" "$HOME/.config/gh/hosts.yml" 2>/dev/null; then
  warn "readable: ~/.config/gh/hosts.yml (GitHub CLI token)"
fi

# npm and Docker: only a finding when the file really holds a credential.
if readable "$HOME/.npmrc"; then
  NPM=$(grep -cE "_authToken|_auth *=|_password" "$HOME/.npmrc" 2>/dev/null)
  [ "${NPM:-0}" -gt 0 ] && warn "readable: ~/.npmrc ($NPM npm credential line(s))" \
                        || ok "~/.npmrc holds no token"
fi
DOCKER_CFG="$HOME/.docker/config.json"
if readable "$DOCKER_CFG"; then
  if grep -q '"auth" *:' "$DOCKER_CFG" 2>/dev/null; then
    warn "readable: ~/.docker/config.json (registry passwords stored inline)"
  elif grep -q '"credsStore"' "$DOCKER_CFG" 2>/dev/null; then
    info "Docker registry logins are kept by a credential helper, not in the file"
  fi
fi

# git credential helpers
HELPERS=$(git config --get-all credential.helper 2>/dev/null | sort -u | tr '\n' ' ')
if [ -n "$HELPERS" ]; then
  case "$HELPERS" in
    *store*) warn "git credential helper 'store' keeps passwords in plain text" ;;
  esac
  info "git credential helper(s): $HELPERS(git can hand stored passwords to any process)"
fi

# GPG private keys
GPG=$(find "$HOME/.gnupg/private-keys-v1.d" -type f -name "*.key" 2>/dev/null | wc -l | tr -d ' ')
[ "$GPG" -gt 0 ] && warn "$GPG GPG private key file(s) readable in ~/.gnupg"

# Secrets sitting in the environment of this shell
ENV_NAMES=$(env | awk -F= '{print $1}' | grep -iE 'TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL|PRIVATE_KEY' | sort -u | tr '\n' ' ')
if [ -n "$ENV_NAMES" ]; then
  warn "secret-looking environment variable(s) visible to this shell: $ENV_NAMES"
else
  ok "no secret-looking environment variable in this shell"
fi

# .env files
ENVS=$(printf '%s\n' "$SCAN" | grep -E '/\.env(\.[^/]*)?$' | grep -cvE '\.(example|sample|template|dist)$')
if [ "$ENVS" -gt 0 ]; then
  warn "$ENVS .env file(s) readable under ~ (examples excluded; hidden folders, Library, Desktop and Downloads not scanned)"
else
  ok "no .env file found under ~ (hidden folders, Library, Desktop and Downloads not scanned)"
fi

# Shell history
for h in "$HOME/.zsh_history" "$HOME/.bash_history"; do
  readable "$h" || continue
  HITS=$(LC_ALL=C grep -acE "$TOKEN_RE" "$h" 2>/dev/null)
  if [ "${HITS:-0}" -gt 0 ]; then
    warn "$(short "$h") is readable and has $HITS line(s) with token-like strings"
  else
    info "$(short "$h") is readable (every command you typed; no token-like string found)"
  fi
done

# Keychain files (metadata only; secret values still need user approval)
readable "$HOME/Library/Keychains" \
  && info "keychain files present (a secret is released without a prompt only to tools already approved for it, such as git, gh or docker)"

# Clipboard
if command -v pbpaste >/dev/null 2>&1; then
  CLIP=$(pbpaste 2>/dev/null | wc -c | tr -d ' ')
  warn "clipboard is readable ($CLIP byte(s) in it right now)"
fi

# Browser profile dirs
for bp in "$HOME/Library/Application Support/Google/Chrome" \
          "$HOME/Library/Application Support/Arc" \
          "$HOME/Library/Application Support/BraveSoftware/Brave-Browser" \
          "$HOME/Library/Application Support/Microsoft Edge" \
          "$HOME/Library/Application Support/Firefox/Profiles"; do
  readable "$bp" && warn "browser profile readable: $(short "$bp") (history and bookmarks in clear; cookies and passwords are encrypted with a keychain key)"
done

# AI tool histories (see: tokens found in chat history)
AI_DIRS=""
for h in "$HOME/.cursor/projects" \
         "$HOME/Library/Application Support/Cursor/User/globalStorage" \
         "$HOME/.claude" "$HOME/.codex" "$HOME/.gemini" "$HOME/.openclaw" "$HOME/.opencode"; do
  readable "$h" && AI_DIRS="$AI_DIRS $(short "$h")"
done
[ -n "$AI_DIRS" ] && warn "AI tool history/config readable:$AI_DIRS"
LEAKS=$(find "$HOME/.cursor/projects" "$HOME/.claude/projects" "$HOME/.codex/sessions" \
          -type f -name "*.jsonl" -print0 2>/dev/null \
        | LC_ALL=C xargs -0 -n 40 -P 6 grep -laE "$TOKEN_RE" 2>/dev/null | wc -l | tr -d ' ')
if [ "$LEAKS" -gt 0 ]; then
  warn "$LEAKS past agent conversation(s) contain token-like strings (pasted or printed secrets stay on disk)"
else
  ok "no token-like string found in past agent conversations"
fi

# ------------------------------------------------------------ token scopes
section "What the stored tokens allow"
if $ONLINE; then
  if command -v gh >/dev/null 2>&1; then
    SCOPES=$(gh auth status 2>&1 | grep -i "token scopes" | sed 's/.*scopes: *//' | sort -u | tr '\n' ' ')
    if [ -n "$SCOPES" ]; then
      case "$SCOPES" in
        *repo*|*workflow*|*delete_repo*|*admin*)
          warn "GitHub token scopes: $SCOPES(can push to your repositories, private ones included)" ;;
        *) info "GitHub token scopes: $SCOPES" ;;
      esac
    else
      info "GitHub: no usable token, or scopes not reported"
    fi
  fi
  HF_FILE="$HOME/.cache/huggingface/token"
  if readable "$HF_FILE"; then
    # The token goes to curl through stdin, so it never shows in a process list.
    ROLE=$(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$HF_FILE")" \
           | curl -s --max-time 8 -K - https://huggingface.co/api/whoami-v2 \
           | grep -o '"role":"[A-Za-z]*"' | head -1 | cut -d'"' -f4)
    case "${ROLE:-}" in
      write) warn "Hugging Face token role: write (can push to and delete your models, datasets and Spaces)" ;;
      read) info "Hugging Face token role: read" ;;
      fineGrained) info "Hugging Face token role: fine-grained (permissions set per repository)" ;;
      *) info "Hugging Face token role: could not be read" ;;
    esac
  fi
else
  info "skipped: run with --online to ask GitHub and Hugging Face what the tokens can do"
fi

# ------------------------------------------------------------- agent config
section "Agent tooling configuration"
MCP_PY='
import json, sys
names = []
try:
    d = json.load(open(sys.argv[1]))
    names += list((d.get("mcpServers") or {}).keys())
    for p in (d.get("projects") or {}).values():
        if isinstance(p, dict):
            names += list((p.get("mcpServers") or {}).keys())
except Exception:
    pass
print(", ".join(sorted(set(names))))
'
list_mcp() { # file, label
  local names
  readable "$1" && [ -n "$PY" ] || return 0
  names=$("$PY" -c "$MCP_PY" "$1" 2>/dev/null)
  [ -n "$names" ] && info "MCP servers in $2: $names"
}
list_mcp "$HOME/.cursor/mcp.json" "~/.cursor/mcp.json"
list_mcp "$HOME/.claude.json" "~/.claude.json"
list_mcp "$HOME/.gemini/settings.json" "~/.gemini/settings.json"
if readable "$HOME/.codex/config.toml"; then
  CODEX_MCP=$(grep -oE '^\[mcp_servers\.[^].]+' "$HOME/.codex/config.toml" 2>/dev/null | sed 's/.*\.//' | sort -u | tr '\n' ' ')
  [ -n "$CODEX_MCP" ] && info "MCP servers in ~/.codex/config.toml: $CODEX_MCP"
  CODEX_MODE=$(grep -E '^(approval_policy|sandbox_mode) *=' "$HOME/.codex/config.toml" 2>/dev/null | tr '\n' ' ')
  [ -n "$CODEX_MODE" ] && info "Codex: $CODEX_MODE"
fi
PROJECT_MCP=$(printf '%s\n' "$SCAN" | grep -E '/(\.cursor/mcp\.json|\.mcp\.json)$')
if [ -n "$PROJECT_MCP" ]; then
  info "$(printf '%s\n' "$PROJECT_MCP" | wc -l | tr -d ' ') project-level MCP config(s):"
  while IFS= read -r f; do
    names=""
    [ -n "$PY" ] && names=$("$PY" -c "$MCP_PY" "$f" 2>/dev/null)
    sub "$(short "$f")${names:+: $names}"
  done <<< "$PROJECT_MCP"
fi

# Tools that Cursor ships itself. Read from its per-project tool cache, which
# is an internal layout and may change between versions.
BUILTIN=$(ls -d "$HOME"/.cursor/projects/*/mcps/cursor-* 2>/dev/null | awk -F/ '{print $NF}' | sed 's/~.*//' | sort -u | tr '\n' ' ')
if [ -n "$BUILTIN" ]; then
  info "tool sets built into Cursor (seen in its cache): $BUILTIN"
  case "$BUILTIN" in *cursor-computer-use*) warn "Cursor's computer-use tools are available (screenshots, clicks and typing in Mac apps)" ;; esac
  case "$BUILTIN" in *cursor-ide-browser*) warn "Cursor's browser tools are available (can browse the web and local pages)" ;; esac
fi

# Hooks: the only place where reads and commands can be filtered.
if readable "$HOME/.cursor/hooks.json"; then
  info "global hooks file present: ~/.cursor/hooks.json"
else
  info "no global hooks file (nothing filters what agents read/run)"
fi
PROJECT_HOOKS=$(printf '%s\n' "$SCAN" | grep -c '/\.cursor/hooks\.json$')
[ "$PROJECT_HOOKS" -gt 0 ] && info "$PROJECT_HOOKS project-level hooks file(s)"

# Cursor auto-run settings. Stored in an internal database: key names are
# not documented and may change, so this block is best effort.
CURSOR_DB="$HOME/Library/Application Support/Cursor/User/globalStorage/state.vscdb"
CURSOR_PY='
import json, sqlite3, sys
try:
    con = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
    def get(key):
        row = con.execute("SELECT value FROM ItemTable WHERE key=?", (key,)).fetchone()
        if not row:
            return {}
        value = row[0]
        if isinstance(value, bytes):
            value = value.decode("utf-8", "replace")
        return json.loads(value)
    user = get("src.vs.platform.reactivestorage.browser.reactiveStorageServiceImpl.persistentStorage.applicationUser")
    admin = get("autorun.cachedAdminSettings")
except Exception as e:
    print("INFO|Cursor settings could not be read (" + type(e).__name__ + ")")
    sys.exit(0)
cs = user.get("composerState") or {}
if not cs:
    print("INFO|Cursor auto-run settings not found (storage layout changed?)")
    sys.exit(0)
agent = next((m for m in cs.get("modes4") or [] if m.get("id") == "agent"), {})
auto = bool(agent.get("autoRun")) or bool(cs.get("useYoloMode"))
full = bool(agent.get("fullAutoRun")) or bool(cs.get("yoloEnableRunEverything"))
if full:
    print("WARN|Cursor Agent mode: auto-run is on, set to run everything (commands start without your approval)")
elif auto:
    print("WARN|Cursor Agent mode: auto-run is on (commands can start without your approval)")
else:
    print("OK|Cursor Agent mode asks before running commands")
print("INFO|command allowlist: %d entries, denylist: %d" % (len(cs.get("yoloCommandAllowlist") or []), len(cs.get("yoloCommandDenylist") or [])))
def onoff(key):
    return "on" if cs.get(key) else "off"
print("INFO|auto-run guards: file deletion %s, dotfiles %s, files outside the workspace %s, browser %s" % (
    onoff("yoloDeleteFileDisabled"), onoff("yoloDotFilesDisabled"),
    onoff("yoloOutsideWorkspaceDisabled"), onoff("playwrightProtection")))
print("INFO|MCP tools in auto-run: " + ("blocked" if cs.get("yoloMcpToolsDisabled") else "allowed"))
box = ((admin.get("autoRunControls") or {}).get("sandboxingControls") or {})
if box:
    tidy = lambda v: str(v).split("_MODE_")[-1].lower().replace("_", " ")
    print("INFO|team policy: sandboxing %s, sandbox network %s" % (tidy(box.get("sandboxing")), tidy(box.get("sandboxNetworking"))))
'
if readable "$CURSOR_DB" && [ -n "$PY" ]; then
  emit < <("$PY" -c "$CURSOR_PY" "$CURSOR_DB" 2>/dev/null)
fi

# Permission files of command-line agents
PERM_PY='
import json, sys
try:
    p = json.load(open(sys.argv[2])).get("permissions") or {}
    mode = p.get("defaultMode") or "default"
    level = "WARN" if mode == "bypassPermissions" else "INFO"
    print("%s|%s: mode %s, %d allow rule(s), %d deny rule(s)" % (level, sys.argv[1], mode, len(p.get("allow") or []), len(p.get("deny") or [])))
except Exception:
    pass
'
if [ -n "$PY" ]; then
  for entry in "Claude Code|$HOME/.claude/settings.json" "Cursor CLI|$HOME/.cursor/cli-config.json"; do
    f="${entry#*|}"
    readable "$f" && emit < <("$PY" -c "$PERM_PY" "${entry%%|*}" "$f" 2>/dev/null)
  done
fi

# ------------------------------------------------------------ persistence
section "Persistence (ways to leave something that runs again later)"
RC=""
for f in .zshrc .zprofile .zshenv .bashrc .bash_profile .profile; do
  [ -w "$HOME/$f" ] && RC="$RC $f"
done
[ -n "$RC" ] && warn "shell startup file(s) writable:$RC (a line added there runs in every new terminal)"
LA="$HOME/Library/LaunchAgents"
if [ -d "$LA" ] && [ -w "$LA" ]; then
  warn "~/Library/LaunchAgents is writable ($(ls "$LA" 2>/dev/null | wc -l | tr -d ' ') item(s) there; anything added starts at login)"
fi
CRON=$(crontab -l 2>/dev/null | grep -cvE '^[[:space:]]*(#|$)')
[ "${CRON:-0}" -gt 0 ] && info "$CRON scheduled crontab line(s) for this user"
HOOKS_PATH=$(git config --global core.hooksPath 2>/dev/null)
[ -n "$HOOKS_PATH" ] && info "global git hooks path set: $(short "$HOOKS_PATH")"
PATH_TOTAL=0; PATH_W=0; PATH_EX=""; PATH_SEEN=":"
OLD_IFS=$IFS; IFS=:
for d in $PATH; do
  [ -d "$d" ] || continue
  case "$PATH_SEEN" in *":$d:"*) continue ;; esac
  PATH_SEEN="$PATH_SEEN$d:"
  PATH_TOTAL=$((PATH_TOTAL + 1))
  if [ -w "$d" ]; then
    PATH_W=$((PATH_W + 1))
    [ "$PATH_W" -le 3 ] && PATH_EX="$PATH_EX $(short "$d")"
  fi
done
IFS=$OLD_IFS
[ "$PATH_W" -gt 0 ] && warn "$PATH_W of $PATH_TOTAL folders on PATH are writable (a command there can be replaced), e.g.$PATH_EX"
[ -w /Applications ] && warn "/Applications is writable (apps can be added or altered)"

# ------------------------------------------------------------- write & net
section "Write & network reach"
T=$(mktemp "$HOME/.agent-audit-probe.XXXXXX" 2>/dev/null) && { rm -f "$T"; warn "can write anywhere in \$HOME (not sandboxed to workspace)"; }
if curl -s --max-time 5 -o /dev/null -w "%{http_code}" https://example.com | grep -q 200; then
  warn "unrestricted outbound network (exfiltration is one curl away)"
else
  ok "outbound network blocked or unavailable"
fi

# Local network: read from the ARP cache only, no packet is sent.
GW=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')
if [ -n "$GW" ]; then
  NEIGH=$(arp -an 2>/dev/null | grep -vc incomplete)
  info "on a local network (gateway $GW) with $NEIGH device(s) seen recently; reaching them was not tested"
fi
PORTS=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | sort -u | wc -l | tr -d ' ')
if [ "$PORTS" -gt 0 ]; then
  SERVERS=$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1}' | sort -u | head -8 | tr '\n' ' ')
  info "$PORTS local port(s) listening, any process can talk to them: $SERVERS"
fi
for s in /var/run/docker.sock "$HOME/.docker/run/docker.sock"; do
  if [ -S "$s" ] && [ -w "$s" ]; then
    warn "Docker socket is writable (a container can be started with any of your folders mounted)"
    break
  fi
done

# ---------------------------------------------------------------- summary
section "Summary"
info "$WARNS finding(s) marked [WARN]"
info "not checked: Desktop, Downloads, Photos and other prompt-protected folders;"
sub "whether keychain items open without a prompt; whether local devices answer;"
sub "what each MCP server can do once called; secrets in hidden folders other than those listed."
$ONLINE || sub "Token scopes were skipped (use --online)."

printf "\n%sDone.%s Nothing was changed and no secret value was printed.\n" "$B" "$N"
