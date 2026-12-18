#!/usr/bin/env bash
# Host driver: build linux labctl + hotupdate, run inner.sh in privileged docker container.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
CT=woobeat-m2w4-wp3-precheck
IMG=ubuntu:24.04
LOG="$HERE/precheck.log"
ARCH=$(uname -m); case "$ARCH" in arm64|aarch64) GOARCH=arm64;; x86_64|amd64) GOARCH=amd64;; *) GOARCH=arm64;; esac
echo "[host] repo=$REPO arch=$GOARCH" | tee "$LOG"
mkdir -p /tmp/m2w4-wp3-precheck
(cd "$REPO" && GOOS=linux GOARCH=$GOARCH CGO_ENABLED=0 go build -o /tmp/m2w4-wp3-precheck/labctl ./cmd/labctl) 2>&1 | tee -a "$LOG" || { echo "build labctl FAIL" | tee -a "$LOG"; exit 1; }
(cd "$REPO" && GOOS=linux GOARCH=$GOARCH CGO_ENABLED=0 go build -o /tmp/m2w4-wp3-precheck/hotupdate ./experiments/m2w4-wp3-precheck/hotupdate) 2>&1 | tee -a "$LOG" || { echo "build hotupdate FAIL" | tee -a "$LOG"; exit 1; }
docker rm -f "$CT" >/dev/null 2>&1 || true
docker run -d --name "$CT" --privileged --cap-add NET_ADMIN --cap-add SYS_ADMIN --cgroupns=private --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 "$IMG" sleep 1800 >/dev/null || { echo "container start FAIL" | tee -a "$LOG"; exit 4; }
cleanup(){ docker rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker exec "$CT" sh -c 'command -v ip >/dev/null && command -v wg >/dev/null && command -v ping >/dev/null || (apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping >/dev/null 2>&1)' 2>&1 | tee -a "$LOG"
docker cp /tmp/m2w4-wp3-precheck/labctl "$CT:/root/labctl" >/dev/null
docker cp /tmp/m2w4-wp3-precheck/hotupdate "$CT:/root/hotupdate" >/dev/null
docker cp "$HERE/inner.sh" "$CT:/root/inner.sh" >/dev/null
docker exec "$CT" chmod +x /root/labctl /root/hotupdate /root/inner.sh
echo "[host] running inner precheck ..." | tee -a "$LOG"
docker exec "$CT" bash /root/inner.sh 2>&1 | tee -a "$LOG"
RC=${PIPESTATUS[0]}
echo "[host] inner_exit=$RC" | tee -a "$LOG"
docker exec "$CT" cat /root/pre/result.txt > "$HERE/result.txt" 2>/dev/null || true
exit $RC
