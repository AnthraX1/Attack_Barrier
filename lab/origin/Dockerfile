FROM alpine:latest
RUN apk add --no-cache python3
WORKDIR /app
COPY origin.py /app/origin.py
ENV ORIGIN_BIND=0.0.0.0:9000
EXPOSE 9000
CMD ["python3", "-u", "-B", "/app/origin.py"]
