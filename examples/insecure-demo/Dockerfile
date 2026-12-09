# INTENTIONALLY INSECURE demo image. Do not build for real use.
FROM python:latest
ADD https://example.com/install.sh /install.sh
COPY . /app
RUN pip install flask requests pyyaml
CMD ["python", "/app/app.py"]
