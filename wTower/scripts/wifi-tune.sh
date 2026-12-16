#!/usr/bin/env bash
# Cross-platform Wi-Fi tuner for macOS (arm64/x86_64), Linux (x86_64/arm64), and Windows (Git Bash/WSL).
# Interactive: bash scripts/wifi-tune.sh
# Non-interactive: bash scripts/wifi-tune.sh --once [--json] [--no-dns] [--csv path]
# Self-check: bash scripts/wifi-tune.sh --selftest
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CSV="${WIFI_TUNE_CSV:-$SCRIPT_DIR/wifi-results.csv}"
HEADER="time,os,arch,band,channel,width,signal,noise,router_ms,internet_ms,jitter_ms,loss_pct,down_mbps,up_mbps,rpm,score"

ONCE=0
JSON_OUT=0
TABLE_ONLY=0
NO_DNS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --once) ONCE=1 ;;
    --json) JSON_OUT=1; ONCE=1; NO_DNS=1 ;;
    --table) TABLE_ONLY=1 ;;
    --no-dns) NO_DNS=1 ;;
    --csv) shift; [ -n "$1" ] && CSV="$1" ;;
    --selftest) SELFTEST=1 ;;
    -h|--help)
      echo "Usage: $0 [--once] [--json] [--table] [--no-dns] [--csv PATH] [--selftest]"
      exit 0
      ;;
  esac
  shift
done

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s 2>/dev/null || echo unknown)"
  raw_arch="$(uname -m 2>/dev/null || echo unknown)"
  ARCH="$raw_arch"
  case "$raw_os" in
    Darwin) OS="darwin" ;;
    Linux)
      if grep -qi microsoft /proc/version 2>/dev/null; then
        OS="wsl"
      else
        OS="linux"
      fi
      ;;
    MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
    *) OS="unknown" ;;
  esac
}

# ---- parsers (tested by --selftest) -----------------------------------------

# macOS system_profiler SPAirPortDataType -> "band channel width signal noise"
parse_wifi_darwin() {
  awk '/Current Network Information:/ {on=1}
    /Other Local Wi-Fi Networks:|awdl0:/ {on=0}
    on && $1=="Channel:" && !c {
      c=$2; b=$3; w=$4;
      gsub(/[(,]/,"",b); gsub(/MHz\)/,"",w);
      if (b=="2.4GHz") b="2GHz";
    }
    on && $1=="Signal" && s=="" {s=$4; n=$7}
    END {if (c) print b, c, (w==""?20:w), (s==""?-65:s), (n==""?-90:n)}'
}

# Linux `iw dev <iface> link` + `iw dev <iface> info` -> "band channel width signal noise"
parse_wifi_linux_iw() {
  awk '
    /freq:/ {
      f=$2+0
      if (f>=5925) b="6GHz"; else if (f>=4900) b="5GHz"; else b="2GHz"
    }
    /signal:/ {s=$2+0}
    /channel / {
      for(i=1;i<=NF;i++) {
        if($i=="channel" && !c) c=$(i+1)+0
        if($i=="width:") {w=$(i+1)+0}
      }
    }
    END {if (c) print (b==""?"5GHz":b), c, (w==""?20:w), (s==""?-65:s), -92}'
}

# Windows `netsh wlan show interfaces` -> "band channel width signal noise"
parse_wifi_windows() {
  awk -F: '
    /Radio type/ {
      rt=$2; gsub(/^[ \t]+|[ \t\r]+$/, "", rt)
      if (rt ~ /802\.11ax|802\.11be/ && ch+0 > 14) b="5GHz"
      else if (rt ~ /802\.11ac|802\.11a|802\.11n/) b="5GHz"
      else b="2GHz"
    }
    /^[ \t]*Channel[ \t]*:/ {
      ch=$2; gsub(/[^0-9]/, "", ch)
      if (ch+0 <= 14) b="2GHz"; else if (ch+0 > 200) b="6GHz"; else b="5GHz"
    }
    /^[ \t]*Signal[ \t]*:/ {
      pct=$2; gsub(/[^0-9]/, "", pct)
      # rough % -> dBm mapping: 100% ~ -50 dBm, 0% ~ -100 dBm
      if (pct != "") sig = int((pct/2) - 100)
    }
    END {if (ch != "") print (b==""?"5GHz":b), ch, 20, (sig==""?-65:sig), -92}'
}

# BSD / Linux ping output -> "avg_ms jitter_ms loss_pct"
parse_ping_unix() {
  awk '
    /packet loss/ {for(i=1;i<=NF;i++) if($i ~ /%/) {l=$i; sub(/%/,"",l)}}
    /min\/avg/ {split($0,p,"="); split(p[2],v,"/"); a=v[2]; j=v[4]}
    END {
      gsub(/[^0-9.]/, "", a); gsub(/[^0-9.]/, "", j); gsub(/[^0-9.]/, "", l)
      print (a==""?9999:a), (j==""?0:j), (l==""?100:l)
    }'
}

# Windows ping.exe output -> "avg_ms jitter_ms loss_pct"
parse_ping_windows() {
  awk '
    /Lost =/ {
      for(i=1;i<=NF;i++) if($i ~ /\([0-9]+%/) {l=$i; gsub(/[^0-9.]/,"",l)}
    }
    /Minimum =/ {
      for(i=1;i<=NF;i++) {
        if($i=="Minimum") mn=$(i+2)
        if($i=="Maximum") mx=$(i+2)
        if($i=="Average") av=$(i+2)
      }
      gsub(/[^0-9.]/,"",mn); gsub(/[^0-9.]/,"",mx); gsub(/[^0-9.]/,"",av)
      if (mn != "" && mx != "") j = sprintf("%.1f", (mx - mn) / 2.0)
    }
    END {printf "%s %s %.1f\n", (av==""?9999:av), (j==""?0:j), (l==""?100:l+0)}'
}

# average score of one setting in CSV: band channel width
avg_score() {
  awk -F, -v b="$1" -v c="$2" -v w="$3" 'NR>1 && $4==b && $5==c && $6==w {s+=$16; n++} END {if(n) printf "%.1f", s/n}' "$CSV"
}

# next channel to try, or the best one once all are tested: band
channel_advice() {
  local list width c s best="" top=0
  case "$1" in
    2GHz) list="1 6 11"; width=20 ;;
    6GHz) list="5 21 37 53 69 85"; width=160 ;;
    *)    list="36 40 44 48 149 153 157 161"; width=80 ;;
  esac
  for c in $list; do
    s=$(avg_score "$1" "$c" "$width")
    if [ -z "$s" ]; then echo "try $c $width"; return; fi
    if awk -v a="$s" -v b="$top" 'BEGIN{exit !(a>b)}'; then top=$s; best=$c; fi
  done
  echo "best ${best:-${list%% *}} $width"
}

print_table() {
  local limit="${1:-12}"
  if [ ! -f "$CSV" ] || [ "$(wc -l < "$CSV" | tr -d ' ')" -le 1 ]; then
    echo "No previous results in $CSV yet."
    return
  fi
  echo
  echo "Previous results (last $limit runs, * = best score):"
  awk -F, -v lim="$limit" '
    NR==1 {next}
    {
      rows[NR]=$0; n=NR
      if ($16+0 > best_s) { best_s=$16+0; best_i=NR }
    }
    END {
      printf "  %-19s %-6s %-4s %-5s %6s %7s %7s %6s %7s %7s %5s %6s\n",
        "TIME", "BAND", "CH", "WIDTH", "SIG", "RTR_MS", "NET_MS", "JIT", "DOWN", "UP", "RPM", "SCORE"
      printf "  %-19s %-6s %-4s %-5s %6s %7s %7s %6s %7s %7s %5s %6s\n",
        "-------------------", "------", "----", "-----", "------", "-------", "-------", "------", "-------", "-------", "-----", "------"
      start = n - lim + 1
      if (start < 2) start = 2
      for (i=start; i<=n; i++) {
        split(rows[i], f, ",")
        mark = (i == best_i) ? "*" : " "
        printf "%s %-19s %-6s %-4s %-5s %6s %7s %7s %6s %7s %7s %5s %6s\n",
          mark, f[1], f[4], f[5], f[6]"M", f[7]"dB", f[9], f[10], f[11], f[13]"M", f[14]"M", f[15], f[16]
      }
    }' "$CSV"
}

if [ "${SELFTEST:-0}" = "1" ]; then
  out=$(printf ' Current Network Information:\n  x:\n   Channel: 11 (2GHz, 20MHz)\n   Signal / Noise: -62 dBm / -89 dBm\n Other Local Wi-Fi Networks:\n   Channel: 6 (2GHz, 20MHz)\n' | parse_wifi_darwin)
  [ "$out" = "2GHz 11 20 -62 -89" ] || { echo "FAIL darwin wifi: $out"; exit 1; }
  out=$(printf 'Connected to aa:bb:cc\n\tfreq: 5180\n\tsignal: -58 dBm\n\tchannel 36 (5180 MHz), width: 80 MHz\n' | parse_wifi_linux_iw)
  [ "$out" = "5GHz 36 80 -58 -92" ] || { echo "FAIL linux wifi: $out"; exit 1; }
  out=$(printf '    Radio type             : 802.11ax\n    Channel                : 149\n    Signal                 : 84%%\n' | parse_wifi_windows)
  [ "$out" = "5GHz 149 20 -58 -92" ] || { echo "FAIL windows wifi: $out"; exit 1; }
  out=$(printf '20 packets transmitted, 20 packets received, 0.0%% packet loss\nround-trip min/avg/max/stddev = 1.0/6.4/9.0/1.2 ms\n' | parse_ping_unix)
  [ "$out" = "6.4 1.2 0.0" ] || { echo "FAIL unix ping: $out"; exit 1; }
  out=$(printf '    Packets: Sent = 20, Received = 20, Lost = 0 (0%% loss),\n    Minimum = 2ms, Maximum = 10ms, Average = 5ms\n' | parse_ping_windows)
  [ "$out" = "5 4.0 0.0" ] || { echo "FAIL windows ping: $out"; exit 1; }
  CSV=$(mktemp); echo "$HEADER" > "$CSV"
  [ "$(channel_advice 2GHz)" = "try 1 20" ] || { echo "FAIL try 2GHz"; exit 1; }
  [ "$(channel_advice 6GHz)" = "try 5 160" ] || { echo "FAIL try 6GHz"; exit 1; }
  for r in 1,20,,,,,,,,,,50 6,20,,,,,,,,,,80 11,20,,,,,,,,,,60; do echo "t,darwin,arm64,2GHz,$r" >> "$CSV"; done
  [ "$(channel_advice 2GHz)" = "best 6 20" ] || { echo "FAIL best: $(channel_advice 2GHz)"; exit 1; }
  print_table 5 >/dev/null || { echo "FAIL table"; exit 1; }
  rm -f "$CSV"; echo "selftest OK"; exit 0
fi

# ---- platform probes --------------------------------------------------------

detect_platform

if [ "$TABLE_ONLY" = "1" ]; then
  print_table 20
  exit 0
fi

get_gateway_and_iface() {
  GW=""; IFACE=""; VPN=0
  case "$OS" in
    darwin)
      IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
      GW=$(route -n get default 2>/dev/null | awk '/gateway:/{print $2}')
      ;;
    linux)
      IFACE=$(ip route show default 2>/dev/null | awk '/default/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
      GW=$(ip route show default 2>/dev/null | awk '/default/{print $3; exit}')
      ;;
    windows|wsl)
      if command -v powershell.exe >/dev/null 2>&1; then
        GW=$(powershell.exe -NoProfile -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop" 2>/dev/null | tr -d '\r')
        IFACE=$(powershell.exe -NoProfile -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias" 2>/dev/null | tr -d '\r')
      elif command -v route.exe >/dev/null 2>&1; then
        GW=$(route.exe print 0.0.0.0 2>/dev/null | awk '$1=="0.0.0.0" && $2=="0.0.0.0" {print $3; exit}')
      fi
      ;;
  esac
  case "$IFACE" in
    utun*|tun*|tap*|wg*|ppp*) VPN=1 ;;
  esac
}

get_wifi_info() {
  local out=""
  case "$OS" in
    darwin)
      out=$(system_profiler SPAirPortDataType 2>/dev/null | parse_wifi_darwin)
      ;;
    linux)
      local dev="$IFACE"
      if [ -z "$dev" ] && command -v iw >/dev/null 2>&1; then
        dev=$(iw dev 2>/dev/null | awk '/Interface/{print $2; exit}')
      fi
      if [ -n "$dev" ] && command -v iw >/dev/null 2>&1; then
        out=$({ iw dev "$dev" link 2>/dev/null; iw dev "$dev" info 2>/dev/null; } | parse_wifi_linux_iw)
      elif command -v nmcli >/dev/null 2>&1; then
        out=$(nmcli -t -f IN-USE,CHAN,SIGNAL dev wifi list 2>/dev/null | awk -F: '$1=="*"{ch=$2; sig=int(($3/2)-100); b=(ch<=14?"2GHz":(ch>200?"6GHz":"5GHz")); print b, ch, 20, sig, -92; exit}')
      fi
      ;;
    windows|wsl)
      if command -v netsh.exe >/dev/null 2>&1; then
        out=$(netsh.exe wlan show interfaces 2>/dev/null | parse_wifi_windows)
      elif command -v netsh >/dev/null 2>&1; then
        out=$(netsh wlan show interfaces 2>/dev/null | parse_wifi_windows)
      fi
      ;;
  esac
  echo "$out"
}

run_ping() {
  local host="$1" count="${2:-20}"
  if [ "$OS" = "windows" ] || [ "$OS" = "wsl" ]; then
    if command -v ping.exe >/dev/null 2>&1 && [ "$OS" = "windows" ]; then
      ping.exe -n "$count" "$host" 2>/dev/null | parse_ping_windows
      return
    fi
  fi
  ping -c "$count" "$host" 2>/dev/null | parse_ping_unix
}

run_speed_test() {
  # Prefer macOS native networkQuality when available
  if [ "$OS" = "darwin" ] && command -v networkQuality >/dev/null 2>&1; then
    local nq d u r
    nq=$(mktemp)
    if networkQuality -c > "$nq" 2>/dev/null; then
      d=$(plutil -extract dl_throughput raw -o - "$nq" 2>/dev/null)
      u=$(plutil -extract ul_throughput raw -o - "$nq" 2>/dev/null)
      r=$(plutil -extract responsiveness raw -o - "$nq" 2>/dev/null)
      rm -f "$nq"
      if [ -n "$d" ] && [ -n "$u" ] && [ -n "$r" ]; then
        awk -v d="$d" -v u="$u" -v r="$r" 'BEGIN{printf "%.1f %.1f %.0f\n", d/1e6, u/1e6, r}'
        return 0
      fi
    fi
    rm -f "$nq"
  fi
  # Cross-platform fallback via curl + concurrent ping for loaded responsiveness (RPM)
  if command -v curl >/dev/null 2>&1; then
    local dl_bps ul_bps loaded_ms rpm ping_tmp
    ping_tmp=$(mktemp)
    (run_ping 1.1.1.1 8 > "$ping_tmp") &
    local p_pid=$!
    dl_bps=$(curl -fsSL -o /dev/null -w '%{speed_download}' --max-time 20 \
      "https://speed.cloudflare.com/__down?bytes=20000000" 2>/dev/null || echo 0)
    ul_bps=$(dd if=/dev/zero bs=65536 count=64 2>/dev/null | \
      curl -fsSL -o /dev/null -w '%{speed_upload}' --max-time 20 -T - \
      "https://speed.cloudflare.com/__up" 2>/dev/null || echo 0)
    wait "$p_pid" 2>/dev/null || true
    read -r loaded_ms _ _ < "$ping_tmp"
    rm -f "$ping_tmp"
    if awk -v d="$dl_bps" 'BEGIN{exit !(d>0)}'; then
      rpm=$(awk -v m="${loaded_ms:-100}" 'BEGIN{if(m<=0) m=1; printf "%.0f", 60000/m}')
      awk -v d="$dl_bps" -v u="${ul_bps:-0}" -v r="$rpm" 'BEGIN{printf "%.1f %.1f %.0f\n", (d*8)/1e6, (u*8)/1e6, r}'
      return 0
    fi
  fi
  return 1
}

[ -f "$CSV" ] || echo "$HEADER" > "$CSV" || exit 1

run_test() {
  local wifi r_ms r_jit r_loss i_ms i_jit i_loss down up rpm loss score prev ts
  [ "$JSON_OUT" = "0" ] && { echo; echo "Testing on $OS/$ARCH (about 30-90 seconds)..."; }
  get_gateway_and_iface
  wifi=$(get_wifi_info)
  read -r BAND CH WIDTH SIG NOISE <<< "$wifi"
  if [ -z "$wifi" ] || [ -z "$GW" ]; then
    if [ "$JSON_OUT" = "1" ]; then
      echo '{"ok":false,"error":"Not connected to Wi-Fi or gateway unavailable"}'
    else
      echo "Not connected to Wi-Fi or gateway unavailable (if on Ethernet or VPN, disconnect VPN and retry on Wi-Fi)."
    fi
    return 1
  fi

  read -r r_ms r_jit r_loss <<< "$(run_ping "$GW" 20)"
  read -r i_ms i_jit i_loss <<< "$(run_ping 8.8.8.8 20)"
  if ! read -r down up rpm <<< "$(run_speed_test)"; then
    if [ "$JSON_OUT" = "1" ]; then
      echo '{"ok":false,"error":"Speed test failed"}'
    else
      echo "Speed test failed; nothing saved."
    fi
    return 1
  fi

  loss=$i_loss
  score=$(awk -v d="$down" -v u="$up" -v r="$rpm" -v l="$loss" 'BEGIN{printf "%.1f", (d+u+r/10)*(100-l)/100}')
  prev=$(awk -F, 'NR>1' "$CSV" | tail -n 1)
  ts=$(date '+%Y-%m-%d %H:%M:%S')
  echo "$ts,$OS,$ARCH,$BAND,$CH,$WIDTH,$SIG,$NOISE,$r_ms,$i_ms,$i_jit,$loss,$down,$up,$rpm,$score" >> "$CSV"

  # Build recommendations
  local recs=()
  [ "$VPN" = "1" ] && recs+=("VPN interface ($IFACE) active on default route: pause VPN for true Wi-Fi baseline.")
  [ "$BAND" = "2GHz" ] && recs+=("Switch to your router's 5 GHz or 6 GHz network if available.")
  [ "$BAND" = "2GHz" ] && [ "$WIDTH" != "20" ] && recs+=("Set 2.4 GHz channel width to 20 MHz to reduce neighbor overlap.")
  [ "$SIG" -lt -67 ] && recs+=("Weak signal ($SIG dBm): move closer or reposition the router/AP.")
  awk -v x="$r_ms" -v j="$r_jit" -v l="$r_loss" 'BEGIN{exit !(x>20 || j>10 || l>0)}' && \
    recs+=("Slow, jittery, or lossy router link (${r_ms} ms, jitter ${r_jit} ms, loss ${r_loss}%): check interference or distance.")
  [ "$rpm" -lt 200 ] && recs+=("Laggy under load ($rpm RPM): enable SQM/QoS on the router and pause background backups.")
  read -r verb c w <<< "$(channel_advice "$BAND")"
  if [ "$verb" = "try" ]; then
    recs+=("Next test: set the router to $BAND channel $c, ${w} MHz.")
  elif [ "$c" = "$CH" ] && [ "$w" = "$WIDTH" ]; then
    recs+=("All tested $BAND channels complete: you are on the best one (ch $c, ${w} MHz).")
  else
    recs+=("All tested $BAND channels complete: switch to channel $c, ${w} MHz.")
  fi

  if [ "$JSON_OUT" = "1" ]; then
    printf '{"ok":true,"time":"%s","os":"%s","arch":"%s","band":"%s","channel":%s,"width":%s,"signal":%s,"noise":%s,"router_ms":%s,"internet_ms":%s,"jitter_ms":%s,"loss_pct":%s,"down_mbps":%s,"up_mbps":%s,"rpm":%s,"score":%s,"recommendations":[' \
      "$ts" "$OS" "$ARCH" "$BAND" "$CH" "$WIDTH" "$SIG" "$NOISE" "$r_ms" "$i_ms" "$i_jit" "$loss" "$down" "$up" "$rpm" "$score"
    local i=0
    for rec in "${recs[@]}"; do
      rec="${rec//\"/\\\"}"
      [ "$i" -gt 0 ] && printf ','
      printf '"%s"' "$rec"
      i=$((i+1))
    done
    printf ']}\n'
    return 0
  fi

  echo "Now ($OS/$ARCH): $BAND channel $CH (${WIDTH}MHz), signal $SIG dBm"
  echo "Router ${r_ms} ms (jitter ${r_jit} ms), internet ${i_ms} ms (jitter ${i_jit} ms), loss ${loss}%"
  echo "Down $down Mbps, up $up Mbps, response $rpm RPM, score $score"
  if [ -n "$prev" ]; then
    echo "$prev" | awk -F, -v s="$score" -v d="$down" -v r="$rpm" \
      '{printf "Since %s (ch %s): score %+.1f, down %+.1f Mbps, response %+d RPM\n", $1, $5, s-$16, d-$13, r-$15}'
  fi
  print_table 12
  echo; echo "Recommendations:"
  for rec in "${recs[@]}"; do echo "- $rec"; done
}

dns_lookup_ms() {
  local server="$1" domain="$2" ms=""
  if command -v dig >/dev/null 2>&1; then
    ms=$(dig @"$server" "$domain" +tries=1 +time=2 2>/dev/null | awk '/Query time:/{print $4}')
  elif command -v nslookup >/dev/null 2>&1; then
    local t0 t1
    t0=$(date +%s%3N 2>/dev/null || echo "")
    if nslookup "$domain" "$server" >/dev/null 2>&1 && [ -n "$t0" ]; then
      t1=$(date +%s%3N 2>/dev/null || echo "$t0")
      ms=$((t1 - t0))
    fi
  fi
  echo "${ms:-2000}"
}

dns_check() {
  [ "$NO_DNS" = "1" ] && return
  get_gateway_and_iface
  [ -z "$GW" ] && return
  local s d t total best="" best_ms=999999 gw_ms=999999
  echo; echo "DNS average lookup time:"
  for s in "$GW" 1.1.1.1 8.8.8.8 9.9.9.9; do
    total=0
    for d in google.com youtube.com amazon.in wikipedia.org github.com; do
      t=$(dns_lookup_ms "$s" "$d")
      total=$((total + t))
    done
    t=$((total / 5)); echo "  $s: $t ms"
    [ "$s" = "$gw" ] && gw_ms=$t
    [ "$t" -lt "$best_ms" ] && { best=$s; best_ms=$t; }
  done
  if [ "$best" = "$gw" ] || [ $((gw_ms - best_ms)) -lt 10 ] || [ "$best_ms" -ge 2000 ]; then
    echo "- Keep your current DNS; no clear gain."; return
  fi
  if [ "$OS" = "darwin" ]; then
    echo "Current Mac DNS: $(networksetup -getdnsservers Wi-Fi 2>/dev/null | tr '\n' ' ')"
    read -r -p "Set this Mac's DNS to $best? [y/N] " a
    [ "$a" = "y" ] && networksetup -setdnsservers Wi-Fi "$best" && echo "Done. Undo: networksetup -setdnsservers Wi-Fi empty"
  elif [ "$OS" = "linux" ]; then
    echo "- Faster DNS available: $best (${best_ms} ms vs ${gw_ms} ms). Configure via NetworkManager/systemd-resolved."
  else
    echo "- Faster DNS available: $best (${best_ms} ms vs ${gw_ms} ms). Configure in Windows Network Adapter / netsh."
  fi
}

dns_check
if [ "$ONCE" = "1" ]; then
  run_test
else
  while run_test; do
    echo; read -r -p "Make the change on the router, reconnect, then press Enter to retest (q to quit): " a || break
    [ "$a" = "q" ] && break
  done
  echo "History saved in $CSV"
fi
