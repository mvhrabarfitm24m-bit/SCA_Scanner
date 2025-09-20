# Use official Python image (slim for smaller size)
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Copy only necessary files
COPY SCA_Scanner/sca_scanner.py .
COPY SCA_Scanner/requirements.txt .
RUN pip install -r requirements.txt

# Create a non-root user and switch to it
RUN useradd -m scauser

# Make sure /app is owned by the non-root user
RUN chown scauser:scauser /app

# Change a user to use
USER scauser

# Set entrypoint (adjust if your script needs args)
ENTRYPOINT ["python", "sca_scanner.py"]
CMD ["--help"]