#!/bin/sh
# Container tests (make test-container). Builds the test image, puts a fake upstream and a
# client on an internal Docker network from a documentation range (no internet), runs
# client_test.py in the client and removes the containers and the network again. A third
# container, the guest (guest.py), routes through the client like a virtual machine, so
# guard_test.py can check forwarded traffic.
#   tests/container/run.sh           build if needed, run
#   tests/container/run.sh --clean   also remove the test image afterwards
#   KEEP=1 tests/container/run.sh    leave the containers running to look around
#   TESTS="client tools init guard v2rayn external package migrate" (default): which *_test.py
#   to run, in this order. package and migrate each get a fresh client container of their own
#   (they install the .deb and fake an old install), removed right after.
# HTTP_PROXY/HTTPS_PROXY, when set to a local proxy, are passed to the image build.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=proxyctl-test:latest
NET=proxyctl-test-net
UP=proxyctl-test-upstream
CLIENT=proxyctl-test-client
GUEST=proxyctl-test-guest

cleanup() {
  [ "${KEEP:-}" = 1 ] && return 0
  docker rm -f "$UP" "$CLIENT" "$GUEST" "$CLIENT-package" "$CLIENT-migrate" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM
KEEP= cleanup

# Rebuild when the Dockerfile or the stand-ins changed since the image was built.
inputs=$(cat "$HERE/Dockerfile" "$HERE"/fake_*.py | sha256sum | cut -c1-16)
have=$(docker image inspect -f '{{ index .Config.Labels "proxyctl.inputs" }}' "$IMAGE" 2>/dev/null || true)
if [ "$have" != "$inputs" ]; then
  proxy=${HTTPS_PROXY:-${https_proxy:-}}
  docker build --network host --build-arg "http_proxy=${HTTP_PROXY:-${http_proxy:-}}" \
    --build-arg "https_proxy=$proxy" --label "proxyctl.inputs=$inputs" -t "$IMAGE" "$HERE"
fi

docker network create --internal --subnet 198.51.100.0/24 "$NET" >/dev/null
docker run -d --init --name "$UP" --network "$NET" --ip 198.51.100.10 \
  --add-host route.test:198.51.100.10 --add-host blocked.test:198.51.100.10 \
  --add-host stream.test:198.51.100.10 --add-host up.test:198.51.100.10 \
  -v "$REPO:/src:ro" "$IMAGE" python3 /src/tests/container/upstream.py >/dev/null
# The client forwards the guest's packets (and sends it no redirects, so it keeps doing so).
docker run -d --init --name "$CLIENT" --network "$NET" --ip 198.51.100.20 --cap-add NET_ADMIN \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.send_redirects=0 \
  --sysctl net.ipv4.conf.default.send_redirects=0 \
  --add-host route.test:198.51.100.10 --add-host blocked.test:198.51.100.10 \
  --add-host stream.test:198.51.100.10 --add-host up.test:198.51.100.10 \
  -v "$REPO:/src:ro" "$IMAGE" sleep infinity >/dev/null
docker run -d --init --name "$GUEST" --network "$NET" --ip 198.51.100.40 --cap-add NET_ADMIN \
  --sysctl net.ipv4.conf.all.accept_redirects=0 --sysctl net.ipv4.conf.default.accept_redirects=0 \
  -v "$REPO:/src:ro" "$IMAGE" python3 /src/tests/container/guest.py >/dev/null

for _ in $(seq 30); do
  docker logs "$UP" 2>&1 | grep -q "upstream ready" && docker logs "$GUEST" 2>&1 \
    | grep -q "guest ready" && break
  sleep 1
done
fresh() {  # fresh NAME IP: another client, for a test that must not share the first one
  docker run -d --init --name "$1" --network "$NET" --ip "$2" --cap-add NET_ADMIN \
    --add-host route.test:198.51.100.10 --add-host blocked.test:198.51.100.10 \
    --add-host stream.test:198.51.100.10 --add-host up.test:198.51.100.10 \
    -v "$REPO:/src:ro" "$IMAGE" sleep infinity >/dev/null
}
status=0
for t in ${TESTS:-client tools init guard v2rayn external package migrate}; do
  rc=0
  case $t in
    package|migrate)
      ip=198.51.100.30
      [ "$t" = migrate ] && ip=198.51.100.31
      fresh "$CLIENT-$t" "$ip"
      docker exec "$CLIENT-$t" python3 "/src/tests/container/${t}_test.py" || rc=$?
      [ "${KEEP:-}" = 1 ] || docker rm -f "$CLIENT-$t" >/dev/null 2>&1 || true
      ;;
    *) docker exec "$CLIENT" python3 "/src/tests/container/${t}_test.py" || rc=$? ;;
  esac
  status=$((status + rc))
done
if [ "${1:-}" = "--clean" ]; then
  cleanup
  docker rmi "$IMAGE" >/dev/null
fi
exit "$status"
