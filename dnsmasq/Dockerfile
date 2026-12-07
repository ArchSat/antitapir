FROM alpine:3.22
RUN apk add --no-cache dnsmasq
COPY dnsmasq.conf /etc/dnsmasq.conf
EXPOSE 53/tcp 53/udp
# healthcheck: и подмена зоны, и апстрим-резолв должны работать
HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=5s \
  CMD sh -c 'nslookup deadorbit.net 127.0.0.1 >/dev/null 2>&1 && nslookup example.com 127.0.0.1 >/dev/null 2>&1'
CMD ["dnsmasq", "--keep-in-foreground"]