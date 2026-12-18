FROM python:3.12-slim
RUN pip install --no-cache-dir grpcio protobuf
WORKDIR /app
COPY . /app
ENV HOST=0.0.0.0 PORT=4471 HS_GRPC=grpc.castrater.xyz:3383
EXPOSE 4471
CMD ["python3", "relay.py"]
