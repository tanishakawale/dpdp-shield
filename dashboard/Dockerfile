FROM node:24-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
RUN npm test && npm run build
FROM nginx:1.28-alpine
COPY nginx.conf /etc/nginx/nginx.conf
COPY proxy_params_shield.conf /etc/nginx/proxy_params_shield.conf
COPY --from=build /app/dist /usr/share/nginx/html
USER 101:101
EXPOSE 8080
ENTRYPOINT ["nginx"]
CMD ["-g","daemon off;"]
