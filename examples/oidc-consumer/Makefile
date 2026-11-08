CONTAINER ?= podman
IDP_BIN ?= basic-oauth2-server
IDP_PORT ?= 18080
KEY ?= ../../tests/keys/rsa-private.pem
RUN := .run
ENV := XDG_CONFIG_HOME=$(RUN)/config XDG_DATA_HOME=$(RUN)/data XDG_STATE_HOME=$(RUN)/state APP_KEY=0123456789012345678901234567890123456789

.PHONY: up clean

up:
	rm -rf $(RUN)
	mkdir -p $(RUN)/config $(RUN)/data $(RUN)/state
	$(ENV) $(IDP_BIN) users create -u alice -p secret
	$(ENV) $(IDP_BIN) clients create --client-id oidc-app --public --algorithm RS256 \
		--oidc --scope openid --scope profile --redirect-uri http://127.0.0.1:9999/callback
	$(ENV) $(IDP_BIN) serve --host 127.0.0.1 --port $(IDP_PORT) --rsa-key main=$(KEY) \
		> $(RUN)/server.log 2>&1 & echo $$! > $(RUN)/server.pid
	sleep 1
	$(CONTAINER) build -t basic-oauth2-server-oidc-consumer .
	$(CONTAINER) run --rm --network host \
		-e ISSUER=http://127.0.0.1:$(IDP_PORT) basic-oauth2-server-oidc-consumer
	kill $$(cat $(RUN)/server.pid) || true

clean:
	rm -rf $(RUN)
