FROM python:3.12-slim
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir .
VOLUME /data
EXPOSE 8545
# Set MINE_TO to your thlv1... address to mine on this node.
ENV MINE_TO=""
CMD ["sh", "-c", "exec halvane node --host 0.0.0.0 --port 8545 --data /data/halvane-blocks.dat ${MINE_TO:+--mine-to $MINE_TO}"]
