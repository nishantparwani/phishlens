FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir -r requirements.txt
COPY phishlens ./phishlens
COPY jaal ./jaal
COPY web ./web
COPY data ./data
EXPOSE 8000
CMD ["python", "-m", "phishlens", "serve", "--host", "0.0.0.0", "--port", "8000"]
