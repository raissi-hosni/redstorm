docker build -t redstorm-zap .
docker run --rm \
  --userns=keep-id \
  -v "$PWD/reports:/app/reports:Z" \
  localhost/redstorm-zap https://example.com