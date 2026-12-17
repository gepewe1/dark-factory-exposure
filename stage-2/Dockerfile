FROM python:3.12-slim

WORKDIR /app

COPY app.py dashboard.py engine.py planner.py storage.py validation.py versions.py ./

ENV PORT=8080
ENV DATA_DIR=/app/data

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["python3", "-u", "app.py"]
