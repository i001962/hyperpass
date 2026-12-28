FROM node:24-slim AS frontend
WORKDIR /src
COPY public-assets.json ./
COPY *.html *.js *.png *.svg *.jpg *.ico ./
COPY .well-known/hyperpass-manifest.json ./.well-known/
COPY brand ./brand
COPY recovery ./recovery
COPY cloudflare/scripts/build.mjs ./cloudflare/scripts/
RUN node cloudflare/scripts/build.mjs

FROM python:3.12-slim
RUN pip install --no-cache-dir grpcio protobuf
WORKDIR /app
COPY relay.py static_assets.py public-assets.json ./
COPY proto_gen ./proto_gen
COPY --from=frontend /src/cloudflare/public ./public
ENV PUBLIC_DIR=/app/public HOST=0.0.0.0 PORT=4471 HS_GRPC=grpc.castrater.xyz:3383
EXPOSE 4471
CMD ["python3", "relay.py"]
