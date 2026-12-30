FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY server.js server2.js start-all.js ./
COPY lib/ ./lib/
COPY library.json SP.json logo.png ./
COPY *.html ./

ENV PORT=3000
ENV UNIT1=http://localhost:3000

EXPOSE 3000 4000

CMD ["node", "start-all.js"]
