FROM python:3.13-slim
WORKDIR /app
COPY bridge.py /app/bridge.py
EXPOSE 8766 8767
CMD ["python3", "/app/bridge.py"]
