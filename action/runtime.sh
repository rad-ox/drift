# SPDX-License-Identifier: MIT
type fail >/dev/null 2>&1 || fail() { echo "drift-action: $1" >&2; exit 2; }
_to_posix() {
  local p="$1" drv rest
  [ -n "$p" ] || return 0
  case "$p" in
    [A-Za-z]:\\*|[A-Za-z]:/*)
      if [ -x /usr/bin/cygpath ]; then
        /usr/bin/cygpath -u -- "$p" 2>/dev/null && return 0
      fi
      drv="${p:0:1}"
      drv="${drv,,}"
      rest="${p:2}"
      rest="${rest//\\//}"
      printf '/%s%s' "$drv" "$rest"
      ;;
    *)
      printf '%s' "${p//\\//}"
      ;;
  esac
}
[ -n "${_ORIG_PWD:-}" ] || _ORIG_PWD="$(cd -P . 2>/dev/null && pwd)" || _ORIG_PWD="$PWD"
_abs_path() {
  local p="$1"
  [ -n "$p" ] || return 0
  case "$p" in
    /*|[A-Za-z]:/*|[A-Za-z]:\\*) printf '%s' "$p" ;;
    *) printf '%s/%s' "${_ORIG_PWD%/}" "$p" ;;
  esac
}
_sanitize_path() {
  local cr="$_ORIG_PWD" wr="" sp="" py_sp="" d ws_p pl_p tc_p
  ws_p="$(_to_posix "${GITHUB_WORKSPACE:-}")"
  if [ -n "$ws_p" ] && [ -d "$ws_p" ]; then
    wr="$(cd -P -- "$ws_p" 2>/dev/null && pwd || true)"
  fi
  _ad_to() {
    local target="$1" x="$2" rp cur
    [ -n "$x" ] || return 0
    case "$x" in /*|[A-Za-z]:/*) ;; *) return 0 ;; esac
    [ -d "$x" ] && [ -x "$x" ] || return 0
    rp="$(cd -P -- "$x" 2>/dev/null && pwd)" || return 0
    [ -n "$rp" ] || return 0
    case "$rp" in /*|[A-Za-z]:/*) ;; *) return 0 ;; esac
    case "$rp" in "$cr"|"$cr"/*) return 0 ;; esac
    [ -n "$wr" ] && case "$rp" in "$wr"|"$wr"/*) return 0 ;; esac
    if [ "$target" = "py" ]; then
      case ":$py_sp:" in *":$rp:"*) return 0 ;; esac
      py_sp="${py_sp:+$py_sp:}$rp"
    else
      case ":$sp:" in *":$rp:"*) return 0 ;; esac
      sp="${sp:+$sp:}$rp"
    fi
  }
  pl_p="$(_to_posix "${pythonLocation:-}")"
  tc_p="$(_to_posix "${RUNNER_TOOL_CACHE:-}")"
  if [ -n "$pl_p" ]; then
    for d in "${pl_p%/}/bin" "${pl_p%/}"; do
      _ad_to py "$d"
    done
  fi
  if [ -n "$tc_p" ]; then
    for d in "${tc_p%/}"/Python/*/x64/bin "${tc_p%/}"/Python/*/x64 \
      "${tc_p%/}"/Python/*/arm64/bin "${tc_p%/}"/Python/*/arm64; do
      _ad_to py "$d"
    done
  fi
  for d in /usr/bin /bin /usr/sbin /sbin /usr/local/bin /opt/homebrew/bin \
    /mingw64/bin "/c/Program Files/Git/usr/bin" "/c/Program Files/Git/mingw64/bin" \
    "/c/Program Files/PowerShell/7" /c/Windows/System32 /c/Windows/System32/OpenSSH \
    /c/hostedtoolcache/windows/Python/*/x64; do
    _ad_to main "$d"
  done
  if [ -n "$tc_p" ]; then
    for d in "${tc_p%/}"/PowerShell/*/x64; do
      _ad_to main "$d"
    done
  fi
  if [ -n "$py_sp" ]; then
    IFS=':' read -ra _py_arr <<< "$py_sp"
    for d in "${_py_arr[@]+"${_py_arr[@]}"}"; do
      _ad_to main "$d"
    done
  fi
  export PATH="$sp" _SAFE_CWD="$cr" _SAFE_WS="$wr" _SAFE_PY_DIRS="$py_sp" NoDefaultCurrentDirectoryInExePath=1
}
_sanitize_path
resolve_tool() {
  local kind="$1" c d n t tp names search_dirs
  if [ "$kind" = "python" ]; then
    names=(python3 python python.exe)
    search_dirs="${_SAFE_PY_DIRS:+${_SAFE_PY_DIRS}:}${PATH:-}"
  else
    names=(pwsh pwsh.exe)
    search_dirs="${PATH:-}"
  fi
  [ -n "$search_dirs" ] || return 1
  IFS=':' read -ra _pd <<< "$search_dirs"
  for d in "${_pd[@]+"${_pd[@]}"}"; do
    [ -n "$d" ] || continue
    for n in "${names[@]}"; do
      c="${d%/}/${n}"
      [ -f "$c" ] && [ -x "$c" ] || continue
      t="$(readlink -f -- "$c" 2>/dev/null || printf '%s' "$c")"
      tp="${t%/*}"
      [ -n "$tp" ] || tp="/"
      case "$tp" in "$_SAFE_CWD"|"$_SAFE_CWD"/*) continue ;; esac
      [ -n "$_SAFE_WS" ] && case "$tp" in "$_SAFE_WS"|"$_SAFE_WS"/*) continue ;; esac
      if [ "$kind" = "python" ]; then
        "$c" -I -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1 || continue
      fi
      printf '%s' "$c"
      return 0
    done
  done
  return 1
}
_enter_action_cwd() {
  local act_p act_r
  act_p="$(_to_posix "${GITHUB_ACTION_PATH:-}")"
  if [ -n "$act_p" ] && [ -d "$act_p" ]; then
    act_r="$(cd -P -- "$act_p" 2>/dev/null && pwd || true)"
    if [ -n "$act_r" ]; then
      case "$act_r" in
        "$_SAFE_CWD"|"$_SAFE_CWD"/*) ;;
        *)
          if [ -z "$_SAFE_WS" ] || { [ "$act_r" != "$_SAFE_WS" ] && [[ "$act_r" != "$_SAFE_WS"/* ]]; }; then
            cd -- "$act_r"
            return 0
          fi
          ;;
      esac
    fi
  fi
  _action_tmp_cwd="$(mktemp -d "${RUNNER_TEMP:-/tmp}/drift-action-cwd.XXXXXX")"
  cd -- "$_action_tmp_cwd"
}
_check_action_helper() {
  local raw_path="${ACTION_DIR:-$(_to_posix "${GITHUB_ACTION_PATH:-}")}" act_path p ws="${_SAFE_WS:-$_SAFE_CWD}" dir
  case "$raw_path" in /*|[A-Za-z]:/*) ;; *) fail "invalid Action path" ;; esac
  act_path="$(cd -P -- "$raw_path" 2>/dev/null && pwd)" || fail "invalid Action path"
  ACTION_DIR="$act_path"
  p="$ACTION_DIR/action"
  [ ! -L "$p" ] && [ ! -L "$p/$1" ] && [ -f "$p/$1" ] || fail "unsafe Action helper: $1"
  dir="$(cd -P -- "$p" && pwd)" || fail "invalid Action helper path"
  case "$dir" in "$_SAFE_CWD"|"$_SAFE_CWD"/*|"$ws"|"$ws"/*) fail "Action helper inside checkout" ;; esac
}
