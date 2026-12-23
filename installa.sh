#!/bin/bash
# Installa i servizi di Vedetta. Uso: sudo ./installa.sh   Per toglierli: sudo ./installa.sh rimuovi
set -euo pipefail
[ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "Usa: sudo ./installa.sh"; exit 1; }
cartella="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
dest=/etc/systemd/system
if [ "${1:-}" = rimuovi ]; then
  systemctl disable --now vedetta-scan.timer vedetta-nmap.socket || true
  rm -f "$dest"/vedetta-scan.{service,timer} "$dest"/vedetta-report.service "$dest"/vedetta-nmap{.socket,@.service}
  systemctl daemon-reload
  echo "Servizi rimossi. Dati e report restano in $cartella"
  exit 0
fi
mancano=()
for c in nmap:nmap avahi-browse:avahi-utils upnpc:miniupnpc ssh-audit:ssh-audit; do
  command -v "${c%%:*}" >/dev/null || mancano+=("${c##*:}")
done
[ ${#mancano[@]} = 0 ] || apt-get install -y "${mancano[@]}"
[ -e "$cartella/vedetta.toml" ] || install -m 600 -o "$SUDO_USER" -g "$(id -gn "$SUDO_USER")" "$cartella/vedetta.esempio.toml" "$cartella/vedetta.toml"
install -d -m 700 -o "$SUDO_USER" -g "$(id -gn "$SUDO_USER")" "$cartella/dati" "$cartella/report"
for f in "$cartella"/systemd/vedetta-*; do
  sed -e "s|@UTENTE@|$SUDO_USER|g" -e "s|@CARTELLA@|$cartella|g" "$f" > "$dest/$(basename "$f")"
done
systemctl daemon-reload
systemctl enable -q vedetta-nmap.socket
systemctl restart vedetta-nmap.socket
echo "Servizi installati. La scansione automatica e' ancora spenta."
echo "Prova:   sudo systemctl start --no-block vedetta-scan && ./vedetta.py segui"
echo "Accendi: sudo systemctl enable --now vedetta-scan.timer"
