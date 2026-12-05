FROM node:22-alpine

WORKDIR /app

COPY packages/mcp/package.json ./packages/mcp/package.json
COPY packages/mcp/bin ./packages/mcp/bin
COPY packages/mcp/src ./packages/mcp/src
COPY LICENSE NOTICE ./

RUN cd packages/mcp && npm install --omit=dev --ignore-scripts && chown -R node:node /app

USER node

ENTRYPOINT ["node", "/app/packages/mcp/bin/sqlward-mcp.mjs"]
