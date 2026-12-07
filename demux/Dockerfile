FROM nginx:alpine
# Оба конфига в образе: nginx.conf (прод, :443) и nginx-test.conf (тест, :10443).
# Прод-контейнер использует default /etc/nginx/nginx.conf; тест — через -c.
COPY nginx.conf nginx-test.conf /etc/nginx/
EXPOSE 443
CMD ["nginx", "-g", "daemon off;"]