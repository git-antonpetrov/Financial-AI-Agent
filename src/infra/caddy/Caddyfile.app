# Публичный site block слушает только адрес edge-сети.
# Ключ JWT сюда не монтируется, а внутренние маршруты RAG обслуживает отдельный caddy-rag.
{$ADMIN_DOMAIN:admin.fin-ai-agent.ru}, {$ADMIN_LOCAL_DOMAIN:admin.fin-ai-agent.local} {
    bind 10.90.10.10

    tls /etc/caddy/edge/caddy.crt /etc/caddy/edge/caddy.key {
        protocols tls1.3
        client_auth {
            mode {$CADDY_CLIENT_AUTH_MODE:require_and_verify}
            trust_pool file {
                pem_file /etc/caddy/certs/ca.crt
                pem_file /etc/caddy/admin-device-renewal/ca.crt
            }
        }
    }

    @device_renewal {
        method POST
        path /api/auth/device-certificate/renew
    }

    # Субъект сертификата в CEL имеет тип pkix.Name. Приведение string()
    # в Caddy 2.11 не имеет перегрузки и обрывает любой запрос пустым 500.
    # Replacer вызывает String() и кладёт DN в заголовок, для блокировки прежних служебных сертификатов.
    route {
        @document_upload path /api/v2/rag/uploads /api/v2/rag/uploads/
        request_body @document_upload {
            max_size 3145728
        }
        request_body @device_renewal {
            max_size 64KB
        }
        request_header X-Edge-Client-Subject {tls_client_subject}

        @retired_client header_regexp X-Edge-Client-Subject bank_service|bank_operator|bank-simulation|agent-runtime-sim

        header {
            Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
            X-Content-Type-Options "nosniff"
            X-Frame-Options "DENY"
            Referrer-Policy "strict-origin-when-cross-origin"
            Permissions-Policy "camera=(), microphone=(), geolocation=()"
            -Server
        }

        abort @retired_client

        # header_up удаляет поле после записи, поэтому маска там стирает
        # уже проверенные значения. Подделку снимает request_header.
        request_header -X-Client-Cert-*
        request_header -X-Proxy-Secret

        reverse_proxy app-server:8000 {
            header_up -X-Edge-Client-Subject
            header_up Host {host}
            header_up X-Real-IP {remote_host}
            header_up X-Forwarded-For {remote_host}
            header_up X-Forwarded-Proto https
            header_up X-Proxy-Secret "{$PROXY_APP_SECRET}"
            # Плейсхолдера статуса проверки нет: непроверенный сертификат
            # обрывается на рукопожатии require_and_verify и сюда не доходит.
            header_up X-Client-Cert-Verify SUCCESS
            header_up X-Client-Cert-Subject {tls_client_subject}
            header_up X-Client-Cert-Issuer {tls_client_issuer}
            header_up X-Client-Cert-Serial {tls_client_serial}
            header_up X-Client-Cert-Fingerprint {tls_client_fingerprint}
            header_up X-Client-Cert-Pem {tls_client_escaped_cert}
            header_up X-Client-Cert-Der {tls_client_certificate_der_base64}

            transport http {
                response_header_timeout 180s
                read_timeout 180s
                write_timeout 180s
            }
        }
    }
}

# Локальный healthcheck отвечает внутри контейнера.
http://127.0.0.1:80, http://localhost:80 {
    handle /health {
        respond "OK" 200
    }
    handle {
        respond "Not Found" 404
    }
}
