FROM node:20-alpine
WORKDIR /app
RUN apk add --no-cache sqlite openssl
COPY package.json ./
RUN corepack enable && corepack prepare pnpm@9 --activate || npm i -g pnpm
COPY . .
RUN pnpm install --no-frozen-lockfile
RUN pnpm prisma generate
EXPOSE 3000
CMD sh -c "pnpm prisma migrate deploy || pnpm prisma migrate dev --name init && pnpm seed && pnpm dev"
