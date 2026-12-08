LTDE agent for Linux
====================

A Linux computer can join an LTDE cluster as an agent: it collects its own logs (/var/log/auth.log or
/var/log/secure, syslog/messages, kern.log, Apache/Nginx access logs, or the systemd journal) and helps the
SOC computer with analysis. The SOC window itself runs on Windows.

1. Install Java 17 or newer:
     Debian/Ubuntu:  sudo apt install openjdk-17-jre-headless
     RHEL/Fedora:    sudo dnf install java-17-openjdk-headless

2. Unpack and start the agent with the cluster key shown on the SOC computer's launcher:
     tar xzf LTDE-linux-agent.tar.gz
     sudo sh LTDE-agent/ltde-agent.sh start XXXX-XXXX-XXXX-XXXX-XXXX

   It prints the key fingerprint (it must match the one on the SOC) and this computer's address.
   Run it as root (sudo) so the logs can be read and the response actions (block address with iptables,
   disable account with usermod) can work.

3. Firewall: the SOC must reach TCP ports 25000-40100 on this computer, except 40070 (the internal MPJ
   daemon, which only the local LTDE Guard uses). The script prints the right ufw / firewalld / iptables
   commands.

4. On the SOC computer: Several computers -> Add IP... (this computer's address) -> Start LTDE.

Stop the agent:   sudo sh LTDE-agent/ltde-agent.sh stop
Files are kept in ~/ltde (for root: /root/ltde).
