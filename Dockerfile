FROM python:3.12-slim
WORKDIR /opt/agentsec
COPY . .
RUN pip install --no-cache-dir -e ".[langgraph]"
ENTRYPOINT ["agentsec"]
CMD ["run", "--output", "/results"]
