#!/bin/sh
# Regenerates demo.webp/.mp4, the feature screenshots and social-preview.png in Docker.
# Starts a throwaway Docker engine (dind) with sample containers and an rdockr built from this
# repo on a private network; nothing is published on host ports. Removes everything at the end.
# Usage: .github/assets/scripts/demo.sh [image]   (default: builds the repo as readme-demo/rdockr)
set -eu
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: keep container paths as written
cd "$(dirname "$0")/../../.."
W=$(pwd -W 2>/dev/null || pwd)  # host path for bind mounts (Windows-aware)
P=readme-demo PW=v1.66.0-noble
IMAGE=${1:-}
if [ -z "$IMAGE" ]; then IMAGE=$P/rdockr:local; docker build -t "$IMAGE" .; fi
cleanup() { docker rm -f $P-app $P-dind >/dev/null 2>&1 || true; docker network rm $P-net >/dev/null 2>&1 || true; docker volume rm $P-sock >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
docker network create $P-net >/dev/null
docker run -d --name $P-dind --network $P-net --privileged -v $P-sock:/dind docker:dind --host=unix:///dind/docker.sock >/dev/null
until docker exec $P-dind docker -H unix:///dind/docker.sock info >/dev/null 2>&1; do sleep 1; done
D="docker exec $P-dind docker -H unix:///dind/docker.sock"
$D run -d --name web -p 8080:80 --label com.docker.compose.project=shop nginx:alpine >/dev/null
$D run -d --name cache --label com.docker.compose.project=shop redis:alpine >/dev/null
$D run -d --name db --label com.docker.compose.project=shop -e POSTGRES_PASSWORD=demo postgres:alpine >/dev/null
$D create --name nightly-job busybox true >/dev/null
$D volume create app-data >/dev/null
GID=$(docker exec $P-dind stat -c %g /dind/docker.sock)
# Non-root image: the socket's group grants access (see README troubleshooting).
docker run -d --name $P-app --network $P-net --group-add "$GID" -v $P-sock:/var/run "$IMAGE" >/dev/null
until [ "$(docker inspect -f '{{.State.Health.Status}}' $P-app)" = healthy ]; do sleep 2; done
TOKEN=$(docker logs $P-app 2>&1 | sed -n 's/^setup_token=//p')
A=/work/.github/assets
docker run --rm --network $P-net --init -v "$W:/work" -e RDOCKR_URL=http://$P-app:9000 -e SETUP_TOKEN="$TOKEN" -e ASSETS=$A/ \
  mcr.microsoft.com/playwright:$PW sh -c "cd /tmp && npm i -s playwright@${PW%%-*} >/dev/null 2>&1 && cp $A/scripts/*.mjs . && rm -rf $A/video && node demo.mjs && node social.mjs"
V=$(ls .github/assets/video/*.webm | head -n1)
F="fps=5,scale=880:-1:flags=lanczos"  # keeps demo.webp under 1 MB
docker run --rm -v "$W:/work" -w /work linuxserver/ffmpeg:latest -y -loglevel error -i "$V" -vf "$F" -c:v libwebp -lossless 0 -quality 35 -compression_level 6 -preset picture -loop 0 .github/assets/demo.webp
docker run --rm -v "$W:/work" -w /work linuxserver/ffmpeg:latest -y -loglevel error -i "$V" -vf "scale=1200:-2" -c:v libx264 -pix_fmt yuv420p -movflags +faststart .github/assets/demo.mp4
rm -rf .github/assets/video
ls -l .github/assets/demo.webp .github/assets/demo.mp4 .github/social-preview.png
