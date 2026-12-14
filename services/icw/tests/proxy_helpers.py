def proxy_config(count=5):
    return {"proxy_pool": "manual", "manual_proxies": [
        {"scheme": "http", "host": f"proxy{index}.test", "port": 8080,
         "username": "", "password": "", "enabled": True, "status": "ok", "tyc_ok": True}
        for index in range(count)
    ]}


class ProxyRepo:
    async def get_runtime_config(self):
        return proxy_config()
