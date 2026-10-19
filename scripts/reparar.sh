#!/usr/bin/env bash
# Repara el cluster tras el arranque: recrea pods caidos y reapunta Nginx.
LOG=/var/log/paas-reparar.log
KC="sudo -u admin1 -H /usr/local/bin/kubectl"
MK="sudo -u admin1 -H /usr/local/bin/minikube"
reg(){ echo "[$(date '+%d/%m/%Y %H:%M:%S')] $*" | tee -a "$LOG"; }

reg "esperando al cluster"
for i in $(seq 1 60); do $KC get nodes >/dev/null 2>&1 && break; sleep 10; done

reg "recreando pods en mal estado"
$KC get pods -A --no-headers 2>/dev/null \
  | awk '$4=="Unknown"||$4=="Error"||$4=="CrashLoopBackOff"||$4=="NodeLost"{print $1" "$2}' \
  | while read -r ns pod; do
      reg "  eliminando $ns/$pod"
      $KC delete pod "$pod" -n "$ns" --force --grace-period=0 >/dev/null 2>&1
    done

IP=$($MK ip 2>/dev/null)
reg "esperando a que responda $IP:30030"
for i in $(seq 1 30); do
  curl -s --max-time 3 -o /dev/null "http://$IP:30030" && { reg "grafana accesible"; break; }
  sleep 10
done

sed -i -E "s/server [0-9.]+:30030/server $IP:30030/" /etc/nginx/sites-available/cloud-lab
sed -i -E "s/server [0-9.]+:30090/server $IP:30090/" /etc/nginx/sites-available/cloud-lab
sed -i -E "s#proxy_pass http://[0-9.]+:30080#proxy_pass http://$IP:30080#" /etc/nginx/sites-available/cloud-lab
nginx -t >/dev/null 2>&1 && systemctl restart nginx
reg "reparacion terminada"
