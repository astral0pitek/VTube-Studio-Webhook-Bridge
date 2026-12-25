import asyncio
import json
import os
import sys
import threading
import websockets
from aiohttp import web

VTS_URI = "ws://127.0.0.1:8001"
HTTP_PORT = 8080
PLUGIN_NAME = "VTS Webhook Bridge"
PLUGIN_DEVELOPER = "LocalUser"

REG_PATH = r"Software\VTSWebhookBridge"
REG_NAME = "token"
REG_FULL = r"HKEY_CURRENT_USER\Software\VTSWebhookBridge\token"

ALLOWED_ORIGINS = {
    f"http://127.0.0.1:{HTTP_PORT}",
    f"http://localhost:{HTTP_PORT}",
}


def enable_console_if_requested():
    wants_console = "--console" in sys.argv
    if wants_console and os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            if kernel32.GetConsoleWindow() == 0:
                if not kernel32.AllocConsole():
                    wants_console = False
            if wants_console:
                # Переподключаем стандартные потоки к новой/существующей консоли.
                sys.stdout = open("CONOUT$", "w", buffering=1, encoding="utf-8", errors="replace")
                sys.stderr = open("CONOUT$", "w", buffering=1, encoding="utf-8", errors="replace")
                try:
                    sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
                except Exception:
                    pass
                try:
                    kernel32.SetConsoleTitleW("VTS Webhook Bridge")
                except Exception:
                    pass
                return
        except Exception:
            wants_console = False

    # В GUI-сборке без консоли stdout/stderr могут быть None.
    if not wants_console:
        try:
            devnull = open(os.devnull, "w", encoding="utf-8", errors="replace")
            if sys.stdout is None:
                sys.stdout = devnull
            if sys.stderr is None:
                sys.stderr = devnull
        except Exception:
            pass


def load_token_from_registry():
    if os.name != "nt":
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_READ) as key:
            value, value_type = winreg.QueryValueEx(key, REG_NAME)
        if value_type == winreg.REG_SZ and isinstance(value, str) and value.strip():
            return value.strip()
    except FileNotFoundError:
        return None
    except OSError:
        return None
    return None


def save_token_to_registry(token):
    if os.name != "nt":
        return False, "Сохранение в реестр поддерживается только в Windows"
    if not token or not str(token).strip():
        return False, "Нет токена для сохранения. Сначала получите токен от VTube Studio."
    try:
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, REG_NAME, 0, winreg.REG_SZ, str(token).strip())
        return True, f"Токен сохранён в реестр: {REG_FULL}"
    except OSError as exc:
        return False, f"Не удалось сохранить токен в реестр: {exc}"


def delete_token_from_registry():
    if os.name != "nt":
        return False, "Удаление из реестра поддерживается только в Windows"
    try:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
                try:
                    winreg.DeleteValue(key, REG_NAME)
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            return True, f"Путь уже отсутствует: HKCU\\{REG_PATH}"

        # Удаляем сам раздел, если он пустой (держим реестр в чистоте).
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_QUERY_VALUE) as key:
                subkeys, values, _ = winreg.QueryInfoKey(key)
            if subkeys == 0 and values == 0:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, REG_PATH)
        except OSError:
            pass

        return True, f"Токен удалён из реестра (путь очищен): HKCU\\{REG_PATH}"
    except OSError as exc:
        return False, f"Не удалось удалить токен из реестра: {exc}"


def load_initial_token():
    reg_token = load_token_from_registry()
    if reg_token:
        return reg_token, "registry"
    return None, None



class AuthorizationRequired(Exception):
    """Авторизация требует действия пользователя."""


class PersistentVTSClient:
    def __init__(self):
        initial_token, initial_source = load_initial_token()
        self.ws = None
        self.token = initial_token
        self.token_source = initial_source
        self.connected_event = asyncio.Event()
        self.io_lock = asyncio.Lock()
        self._stop = False
        self._enabled = True
        self._manual_disconnect = False
        self._task = None
        self._force_fresh_auth = False
        self._needs_token_update = False
        self._last_error = None

    def _is_open(self):
        if self.ws is None:
            return False
        # Совместимость с разными версиями библиотеки websockets
        state = getattr(self.ws, "state", None)
        if state is not None:
            return getattr(state, "name", "") == "OPEN"
        return not getattr(self.ws, "closed", True)

    async def start(self):
        self._stop = False
        self._enabled = True
        self._manual_disconnect = False
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._connection_loop())

    async def stop(self):
        self._stop = True
        self._enabled = False
        self._manual_disconnect = False
        await self._close_ws()
        task = self._task
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def connect(self):
        self._stop = False
        self._enabled = True
        self._manual_disconnect = False
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._connection_loop())
        return self.status()

    async def disconnect(self):
        self._enabled = False
        self._manual_disconnect = True
        await self._close_ws()
        task = self._task
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            self._task = None
        return self.status()

    async def reauthorize(self):
        self._force_fresh_auth = True
        self._needs_token_update = True
        self._stop = False
        self._enabled = True
        self._manual_disconnect = False
        await self._close_ws()
        task = self._task
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            self._task = None
        self._task = asyncio.create_task(self._connection_loop())
        return self.status()

    async def _close_ws(self):
        ws = self.ws
        if ws:
            try:
                await ws.close()
            except Exception:
                pass
        async with self.io_lock:
            self.ws = None
        self.connected_event.clear()

    async def _request_new_token(self, ws):
        token_req = {
            "apiName": "VTubeStudioPublicAPI",
            "apiVersion": "1.0",
            "requestID": "auth_token",
            "messageType": "AuthenticationTokenRequest",
            "data": {
                "pluginName": PLUGIN_NAME,
                "pluginDeveloper": PLUGIN_DEVELOPER,
            },
        }
        await ws.send(json.dumps(token_req))
        raw = await asyncio.wait_for(ws.recv(), timeout=15)
        resp = json.loads(raw)

        if resp.get("messageType") == "APIError":
            msg = resp.get("data", {}).get("message", "VTS отклонил запрос токена")
            raise AuthorizationRequired(f"VTS отклонил запрос токена: {msg}")

        new_token = resp.get("data", {}).get("authenticationToken")
        if not new_token:
            raise AuthorizationRequired("VTS не вернул authenticationToken")

        self.token = new_token
        self.token_source = "runtime"
        self._needs_token_update = True
        self._last_error = None
        print("[VTS] Получен новый токен. При необходимости сохраните его в реестр кнопкой в интерфейсе.")

    async def _authenticate_with_token(self, ws):
        auth_req = {
            "apiName": "VTubeStudioPublicAPI",
            "apiVersion": "1.0",
            "requestID": "auth",
            "messageType": "AuthenticationRequest",
            "data": {
                "pluginName": PLUGIN_NAME,
                "pluginDeveloper": PLUGIN_DEVELOPER,
                "authenticationToken": self.token,
            },
        }
        await ws.send(json.dumps(auth_req))
        raw = await asyncio.wait_for(ws.recv(), timeout=10)
        resp = json.loads(raw)

        if resp.get("messageType") == "APIError":
            self._last_error = resp.get("data", {}).get("message", "Ошибка авторизации")
            return False

        authenticated = bool(resp.get("data", {}).get("authenticated"))
        if not authenticated:
            self._last_error = "VTS отклонил токен"
        return authenticated

    async def _authenticate(self, ws):
        if self._force_fresh_auth:
            await self._request_new_token(ws)
            self._force_fresh_auth = False
            if not await self._authenticate_with_token(ws):
                raise AuthorizationRequired("Не удалось авторизоваться новым токеном")
            return

        if not self.token:
            await self._request_new_token(ws)
            if not await self._authenticate_with_token(ws):
                raise AuthorizationRequired("Не удалось авторизоваться новым токеном")
            return

        authenticated = await self._authenticate_with_token(ws)
        if authenticated:
            if self.token_source == "registry":
                self._needs_token_update = False
                self._last_error = None
            return

        # Сохранённый/текущий токен не подошёл — удаляем устаревший токен из реестра (если есть) и запрашиваем новый.
        deleted, delete_message = delete_token_from_registry()
        if deleted:
            print(f"[VTS] Старый токен не подошёл. {delete_message}")
        else:
            print(f"[VTS] Старый токен не подошёл. Не удалось очистить реестр: {delete_message}")

        await self._request_new_token(ws)
        if not await self._authenticate_with_token(ws):
            raise AuthorizationRequired("Не удалось авторизоваться новым токеном")
        self._needs_token_update = True

    async def _connection_loop(self):
        while not self._stop and self._enabled:
            try:
                async with websockets.connect(
                    VTS_URI,
                    ping_interval=20,
                    ping_timeout=20,
                    close_timeout=5,
                ) as ws:
                    await self._authenticate(ws)
                    async with self.io_lock:
                        self.ws = ws
                    self.connected_event.set()
                    if self.token_source == "registry":
                        print("[VTS] Соединение установлено с токеном из реестра.")
                    else:
                        print("[VTS] Соединение установлено с новым токеном.")
                    if self._needs_token_update:
                        print("[VTS] Токен не сохранён. При необходимости сохраните его в реестр через интерфейс.")
                    self._last_error = None

                    # Держим соединение живым и ждём закрытия сокета
                    await ws.wait_closed()
            except asyncio.CancelledError:
                break
            except AuthorizationRequired as exc:
                self._last_error = str(exc)
                self._enabled = False
                print(f"[VTS] {exc}")
                break
            except Exception as exc:
                self._last_error = str(exc)
                print(f"[VTS] Нет соединения ({exc}). Повтор через 2 сек...")
            finally:
                self.connected_event.clear()
                async with self.io_lock:
                    self.ws = None

            if self._enabled and not self._stop:
                await asyncio.sleep(2)

    async def send_request(self, message_type, data=None):
        if not self._enabled:
            return {"error": "Подключение к VTube Studio выключено (нажмите «Подключить» или «Переавторизоваться»)"}

        try:
            await asyncio.wait_for(self.connected_event.wait(), timeout=10)
        except asyncio.TimeoutError:
            return {"error": "VTube Studio недоступен (проверьте API на порту 8001)"}

        async with self.io_lock:
            if not self._is_open():
                return {"error": "Соединение с VTS переподключается"}
            try:
                payload = {
                    "apiName": "VTubeStudioPublicAPI",
                    "apiVersion": "1.0",
                    "requestID": "bridge_req",
                    "messageType": message_type,
                    "data": data or {},
                }
                await self.ws.send(json.dumps(payload))
                raw = await asyncio.wait_for(self.ws.recv(), timeout=10)
                return json.loads(raw)
            except Exception as exc:
                try:
                    await self.ws.close()
                except Exception:
                    pass
                self.ws = None
                self.connected_event.clear()
                return {"error": f"Ошибка обмена с VTS: {exc}"}

    def status(self):
        connected = self._is_open() and self.connected_event.is_set()
        if not self._enabled and not self._stop and self._manual_disconnect:
            state = "disconnected"
        elif not self._enabled and not self._stop and self._last_error:
            state = "error"
        elif connected and self._needs_token_update:
            state = "connected_token_update_needed"
        elif connected:
            state = "connected"
        elif self._last_error:
            state = "error"
        else:
            state = "connecting"

        return {
            "state": state,
            "connected": connected,
            "enabled": self._enabled,
            "manual_disconnect": self._manual_disconnect,
            "token_source": self.token_source,
            "token_available": bool(self.token),
            "needs_token_update": self._needs_token_update,
            "last_error": self._last_error,
            "token_registry_path": REG_FULL,
        }


vts = PersistentVTSClient()


def _apply_cors(response, request, public=False):
    if public:
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "*"
        response.headers["Access-Control-Allow-Private-Network"] = "true"
        return response

    origin = request.headers.get("Origin")
    if origin and origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Private-Network"] = "true"
    return response


@web.middleware
async def cors_middleware(request, handler):
    # /trigger остаётся публичным вебхуком для Social Stream Ninja и похожих сервисов.
    public = request.path == "/trigger"
    origin = request.headers.get("Origin")

    if request.method == "OPTIONS":
        if not public and origin and origin not in ALLOWED_ORIGINS:
            return _apply_cors(web.Response(status=403), request, public=False)
        return _apply_cors(web.Response(status=204), request, public)

    if not public and origin and origin not in ALLOWED_ORIGINS:
        return _apply_cors(
            web.json_response({"error": "CORS denied"}, status=403),
            request,
            public=False,
        )

    response = await handler(request)
    return _apply_cors(response, request, public)


async def index(request):
    html = """
    <!DOCTYPE html>
    <html lang="ru">
    <head>
        <meta charset="UTF-8">
        <title>VTube Studio → Social Stream Ninja Webhook</title>
        <style>
            body { font-family: system-ui, sans-serif; max-width: 820px; margin: 30px auto; background: #18181b; color: #f4f4f5; padding: 0 15px; }
            select, button, input { padding: 8px 12px; font-size: 14px; border-radius: 6px; border: 1px solid #3f3f46; background: #27272a; color: #fff; }
            button { cursor: pointer; background: #6366f1; border: none; font-weight: 500; }
            button:hover { background: #4f46e5; }
            button.secondary { background: #3f3f46; }
            button.secondary:hover { background: #52525b; }
            .controls { display: flex; gap: 10px; align-items: center; margin-bottom: 20px; flex-wrap: wrap; }
            .row { display: flex; gap: 10px; align-items: center; margin-bottom: 10px; background: #27272a; padding: 10px 14px; border-radius: 8px; }
            .hk-name { min-width: 180px; font-weight: 600; }
            .url { flex: 1; font-family: monospace; font-size: 12px; color: #a5b4fc; }
            .toast { position: fixed; bottom: 20px; right: 20px; background: #10b981; color: #fff; padding: 10px 16px; border-radius: 6px; display: none; }
            .status { padding: 8px 12px; border-radius: 6px; background: #27272a; font-size: 13px; }
            .notice { display: none; margin-bottom: 20px; padding: 12px 14px; border-radius: 8px; background: #7c2d12; color: #ffedd5; font-size: 13px; }
            .hint { font-size: 12px; color: #a1a1aa; margin: -10px 0 16px; }
        </style>
    </head>
    <body>
        <h2>VTube Studio → Social Stream Ninja</h2>

        <div class="controls">
            <span id="status" class="status">Статус: загрузка...</span>
            <button class="secondary" onclick="apiAction('connect')">Подключить</button>
            <button class="secondary" onclick="apiAction('disconnect')">Отсоединить</button>
            <button class="secondary" onclick="apiAction('reauthorize')">Переавторизоваться</button>
            <button class="secondary" onclick="showToken()">Показать токен</button>
            <button class="secondary" onclick="saveTokenToRegistry()">Сохранить в реестр</button>
            <button class="secondary" onclick="deleteTokenFromRegistry()">Удалить токен из реестра</button>
        </div>

        <div id="notice" class="notice"></div>
        <div id="tokenHint" class="hint"></div>

        <div id="tokenBox" class="row" style="display:none;">
            <input id="tokenValue" class="url" type="text" readonly>
            <button onclick="copyToken()">Скопировать</button>
        </div>

        <div class="controls">
            <label>Модель:</label>
            <select id="models" onchange="onModelChange()"></select>
            <button class="secondary" onclick="fetchModels()">Обновить</button>
        </div>
        <div class="hint">Список только для просмотра действий. Модель переключается в VTube Studio; ссылки срабатывают на активной модели.</div>
        <div id="hotkeys">Загрузка...</div>
        <div id="toast" class="toast">Скопировано!</div>

        <script>
            let currentHotkeys = [];
            let currentModelId = '';

            const stateLabels = {
                connected: 'подключено',
                connected_token_update_needed: 'подключено, токен нужно обновить',
                disconnected: 'отсоединено вручную',
                connecting: 'подключение...',
                error: 'ошибка'
            };

            function showToast(msg) {
                const t = document.getElementById('toast');
                t.textContent = msg;
                t.style.display = 'block';
                setTimeout(() => t.style.display = 'none', 1800);
            }

            async function refreshStatus() {
                const data = await fetch('/api/status').then(r => r.json());
                const label = stateLabels[data.state] || data.state;
                document.getElementById('status').textContent = 'Статус: ' + label;

                const hint = document.getElementById('tokenHint');
                hint.textContent = 'Токен (по желанию) сохраняется в реестре Windows: ' + (data.token_registry_path || 'HKCU\\Software\\VTSWebhookBridge\\token') + '. Сохранение — только вручную кнопкой «Сохранить в реестр». Для ручной очистки можно удалить этот раздел в regedit.';

                const notice = document.getElementById('notice');
                if (data.needs_token_update) {
                    notice.style.display = 'block';
                    if (data.token_source === 'registry') {
                        notice.textContent = 'Токен из реестра не подошёл. VTS запросил новый токен: нажмите «Показать токен», затем при необходимости «Сохранить в реестр» и перезапустите мост.';
                    } else {
                        notice.textContent = 'Токен получен, но не сохранён. При необходимости нажмите «Сохранить в реестр» для сохранения токена.';
                    }
                } else {
                    notice.style.display = 'none';
                }
            }

            async function apiAction(action) {
                await fetch('/api/' + action, { method: 'POST' });
                setTimeout(refreshStatus, 700);
            }

            async function showToken() {
                const box = document.getElementById('tokenBox');
                if (box.style.display !== 'none') {
                    box.style.display = 'none';
                    document.getElementById('tokenValue').value = '';
                    return;
                }
                const data = await fetch('/api/token').then(r => r.json());
                if (!data.token) {
                    showToast('Токен ещё не получен');
                    return;
                }
                document.getElementById('tokenValue').value = data.token;
                box.style.display = 'flex';
            }

            async function copyToken() {
                await navigator.clipboard.writeText(document.getElementById('tokenValue').value);
                showToast('Токен скопирован!');
            }

            async function saveTokenToRegistry() {
                const res = await fetch('/api/save_token', { method: 'POST' });
                const data = await res.json();
                showToast(data.message || (data.ok ? 'Сохранено' : 'Ошибка'));
                refreshStatus();
            }

            async function deleteTokenFromRegistry() {
                if (!confirm('Удалить сохранённый токен из реестра Windows (HKCU\\Software\\VTSWebhookBridge)?')) {
                    return;
                }
                const res = await fetch('/api/delete_token', { method: 'POST' });
                const data = await res.json();
                showToast(data.message || (data.ok ? 'Удалено' : 'Ошибка'));
                refreshStatus();
            }

            async function fetchModels() {
                const res = await fetch('/api/models');
                const data = await res.json();
                const sel = document.getElementById('models');
                const prev = currentModelId;
                sel.innerHTML = '';
                let selectedId = '';
                (data.models || []).forEach(m => {
                    const opt = document.createElement('option');
                    opt.value = m.modelID;
                    opt.textContent = m.modelName + (m.modelLoaded ? ' (Активна)' : '');
                    sel.appendChild(opt);
                    if (prev ? m.modelID === prev : m.modelLoaded) {
                        selectedId = m.modelID;
                    }
                });
                if (!selectedId && sel.options.length) {
                    selectedId = sel.options[0].value;
                }
                if (selectedId) {
                    sel.value = selectedId;
                }
                currentModelId = selectedId;
                fetchHotkeys();
            }

            function onModelChange() {
                currentModelId = document.getElementById('models').value;
                fetchHotkeys();
            }

            async function fetchHotkeys() {
                const qs = currentModelId ? '?model=' + encodeURIComponent(currentModelId) : '';
                const res = await fetch('/api/hotkeys' + qs);
                const data = await res.json();
                currentHotkeys = data.hotkeys || [];
                renderHotkeys(data.raw_error);
            }

            function renderHotkeys(error) {
                const container = document.getElementById('hotkeys');
                container.innerHTML = '';
                if (error) {
                    container.textContent = 'VTS вернул ошибку: ' + error;
                    return;
                }
                if (!currentHotkeys.length) {
                    container.textContent = 'У этой модели нет настроенных хоткеев.';
                    return;
                }
                currentHotkeys.forEach(hk => {
                    const url = `${window.location.origin}/trigger?hotkey=${encodeURIComponent(hk.hotkeyID)}`;
                    const div = document.createElement('div');
                    div.className = 'row';
                    div.innerHTML = `
                        <div class="hk-name">${hk.name || hk.type}</div>
                        <input class="url" type="text" readonly value="${url}">
                        <button onclick="navigator.clipboard.writeText('${url}'); showToast('Скопировано!')">Копировать</button>
                        <button class="secondary" onclick="fetch('${url}'); showToast('Отправлено в VTS')">Тест</button>
                    `;
                    container.appendChild(div);
                });
            }

            refreshStatus();
            setInterval(refreshStatus, 5000);
            fetchModels();
        </script>
    </body>
    </html>
    """
    return web.Response(text=html, content_type="text/html")


async def api_status(request):
    return web.json_response(vts.status())


async def api_token(request):
    resp = web.json_response({
        "token": vts.token,
        "token_source": vts.token_source,
        "needs_token_update": vts._needs_token_update,
        "registry_path": REG_FULL,
    })
    resp.headers["Cache-Control"] = "no-store"
    return resp


async def api_save_token(request):
    ok, message = save_token_to_registry(vts.token)
    if ok:
        vts.token_source = "registry"
        vts._needs_token_update = False
    return web.json_response({"ok": ok, "message": message, "registry_path": REG_FULL})


async def api_delete_token(request):
    ok, message = delete_token_from_registry()
    if ok and vts.token_source == "registry":
        # Реестр очищен; токен остаётся только в памяти текущего процесса.
        vts.token_source = "runtime" if vts.token else None
        vts._needs_token_update = bool(vts.token)
    return web.json_response({"ok": ok, "message": message, "registry_path": REG_FULL})


async def api_connect(request):
    return web.json_response(await vts.connect())


async def api_disconnect(request):
    return web.json_response(await vts.disconnect())


async def api_reauthorize(request):
    return web.json_response(await vts.reauthorize())


async def api_models(request):
    resp = await vts.send_request("AvailableModelsRequest")
    models = resp.get("data", {}).get("availableModels", [])
    return web.json_response({"models": models, "raw_error": resp.get("error")})


async def api_hotkeys(request):
    model_id = request.query.get("model")
    data = {"modelID": model_id} if model_id else {}
    resp = await vts.send_request("HotkeysInCurrentModelRequest", data)
    hotkeys = resp.get("data", {}).get("availableHotkeys", [])
    error = resp.get("error")
    if resp.get("messageType") == "APIError":
        error = resp.get("data", {}).get("message", "Ошибка VTS")
    return web.json_response({"hotkeys": hotkeys, "raw_error": error})


async def trigger_hotkey(request):
    hotkey_id = request.query.get("hotkey")

    if not hotkey_id:
        return web.json_response({"error": "No hotkey specified"}, status=400)

    resp = await vts.send_request("HotkeyTriggerRequest", {"hotkeyID": hotkey_id})
    return web.json_response({"status": "ok", "vts_response": resp})


async def on_startup(app):
    # В desktop-режиме запуск/остановка VTS управляется из main().
    if not app.get("desktop_mode"):
        await vts.start()


async def on_cleanup(app):
    if not app.get("desktop_mode"):
        await vts.stop()


app = web.Application(middlewares=[cors_middleware])
app.on_startup.append(on_startup)
app.on_cleanup.append(on_cleanup)
app.router.add_get("/", index)
app.router.add_get("/api/status", api_status)
app.router.add_get("/api/token", api_token)
app.router.add_post("/api/save_token", api_save_token)
app.router.add_post("/api/delete_token", api_delete_token)
app.router.add_post("/api/connect", api_connect)
app.router.add_post("/api/disconnect", api_disconnect)
app.router.add_post("/api/reauthorize", api_reauthorize)
app.router.add_get("/api/models", api_models)
app.router.add_get("/api/hotkeys", api_hotkeys)
app.router.add_route("*", "/trigger", trigger_hotkey)


def _run_server(loop: asyncio.AbstractEventLoop, runner: web.AppRunner, ready: threading.Event, errors: list):
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(runner.setup())
        site = web.TCPSite(runner, "127.0.0.1", HTTP_PORT)
        loop.run_until_complete(site.start())
        loop.run_until_complete(vts.start())
        print(f"Мост запущен: http://127.0.0.1:{HTTP_PORT}")
        ready.set()
        loop.run_forever()
    except Exception as exc:
        errors.append(exc)
        ready.set()
    finally:
        try:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.run_until_complete(runner.cleanup())
        except Exception:
            pass
        try:
            loop.close()
        except Exception:
            pass


def main():
    enable_console_if_requested()

    app["desktop_mode"] = True
    loop = asyncio.new_event_loop()
    runner = web.AppRunner(app)
    ready = threading.Event()
    errors = []

    server_thread = threading.Thread(target=_run_server, args=(loop, runner, ready, errors), daemon=True)
    server_thread.start()
    ready.wait(timeout=15)

    if errors:
        err = errors[0]
        print(f"[ERROR] Не удалось запустить сервер: {err}")
        if "--console" in sys.argv:
            try:
                input("Нажмите Enter для выхода...")
            except Exception:
                pass
        return

    url = f"http://127.0.0.1:{HTTP_PORT}"
    try:
        import webview

        window = webview.create_window(
            "VTube Studio Webhook Bridge",
            url=url,
            width=980,
            height=760,
            min_size=(760, 560),
        )

        def on_closed():
            try:
                fut = asyncio.run_coroutine_threadsafe(vts.stop(), loop)
                fut.result(timeout=5)
            except Exception:
                pass
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass

        window.events.closed += on_closed
        # gui='edgechromium' по умолчанию на Windows; fallback оставляем pywebview.
        webview.start()
    except Exception as exc:
        print(f"[WARN] Не удалось открыть окно pywebview ({exc}). Откройте вручную: {url}")
        if "--console" in sys.argv:
            try:
                while server_thread.is_alive():
                    server_thread.join(timeout=1)
            except KeyboardInterrupt:
                pass
        else:
            # В no-console режиме держим процесс живым, пока сервер работает.
            try:
                server_thread.join()
            except KeyboardInterrupt:
                pass
    finally:
        try:
            if loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(vts.stop(), loop)
                try:
                    fut.result(timeout=3)
                except Exception:
                    pass
                loop.call_soon_threadsafe(loop.stop)
        except Exception:
            pass
        server_thread.join(timeout=5)


if __name__ == "__main__":
    main()
