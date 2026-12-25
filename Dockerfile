# Use official Python image
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Run without root; /data holds the shared SQLite file
RUN useradd --create-home trap && mkdir /data && chown trap /data
USER trap

# Expose ports for Flask (5000) and Streamlit (8501)
EXPOSE 5000 8501

# Default command placeholder (services defined in docker-compose.yml)
