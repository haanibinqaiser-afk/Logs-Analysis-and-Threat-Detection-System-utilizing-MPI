#!/bin/sh
# LTDE agent for Linux.
#   ./ltde-agent.sh start XXXX-XXXX-XXXX-XXXX-XXXX   start the agent with the cluster key shown on the SOC computer
#   ./ltde-agent.sh start                            start again with the key saved last time (~/ltde/cluster.key)
#   ./ltde-agent.sh stop                             stop the agent
# Needs Java 17 or newer (Debian/Ubuntu: sudo apt install openjdk-17-jre-headless; RHEL/Fedora: sudo dnf install java-17-openjdk-headless).
# Run it with sudo (or as root) so the agent can read /var/log/auth.log, /var/log/secure and the journal,
# and so response actions (block address, disable account) can work.
cd "$(dirname "$0")" || exit 1

if ! command -v java >/dev/null 2>&1; then
    echo "Java is not installed. Install Java 17 or newer first (see the top of this script)."
    exit 1
fi

case "$1" in
    start)
        if [ -n "$2" ]; then KEY="--key=$2"; else KEY=""; fi
        java -jar LTDE.jar --agent $KEY || exit $?
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
            echo
            echo "ufw is active. Allow the SOC (replace 192.168.1.0/24 with your network) and keep the internal port closed:"
            echo "  sudo ufw allow from 192.168.1.0/24 to any port 25000:40100 proto tcp"
            echo "  sudo ufw deny 40070/tcp"
        elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
            echo
            echo "firewalld is active. Open the LTDE ports for your network:"
            echo "  sudo firewall-cmd --add-port=25000-40069/tcp --add-port=40071-40100/tcp"
        fi
        echo
        echo "Port 40070 (the internal MPJ daemon) should NOT be reachable from other computers. If no firewall is active:"
        echo "  sudo iptables -A INPUT -p tcp --dport 40070 ! -s 127.0.0.1 -j DROP"
        ;;
    stop)
        java -jar LTDE.jar --stop-agent
        ;;
    *)
        echo "usage: $0 start [CLUSTER-KEY] | stop"
        exit 2
        ;;
esac
