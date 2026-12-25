FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
COPY requirements.txt requirements-nlp.txt requirements-storage.txt ./
RUN pip install --no-cache-dir -r requirements-storage.txt
COPY shield ./shield
COPY models/privacy_ner ./models/privacy_ner
USER 10001:10001
EXPOSE 8000
CMD ["python","-m","shield.deploy_start"]
