"""Offline Chromium regression for the Go-embedded workspace. No server or credentials required."""
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

WEB = Path(__file__).resolve().parents[1] / "web"


def node(i):
    cities = ["香港", "大阪", "东京", "法兰克福", "新加坡"]
    city = cities[i % 5]
    status = ["online", "offline", "unsupported", "online", "online", None][i % 6]
    health = {"status": status, "checkedAt": "2026-12-10T11:04:23Z"}
    if status == "online":
        health["latencyMs"] = (i * 29) % 115
    if status == "offline":
        health["offlineSince"] = f"2026-12-{(i % 9) + 1:02}T00:00:00Z"

    return {
        "id": i, "name": f"{city} · 线路 {i:02}", "port": 443,
        "server": f"edge-{i}.example.test", "clash": i % 5 != 2,
        "scheme": ["ss", "trojan", "vmess", "vless"][i % 4],
        "tags": [city, "备用" if i % 2 else "常用"] if status else ["待测试"],
        "health": health if status else None,
    }


def run(browser):
    page = browser.new_page(viewport={"width": 1360, "height": 824}, timezone_id="Asia/Shanghai")
    page.set_default_timeout(3000)
    errors, mutations = [], []
    page.on("pageerror", lambda error: errors.append(str(error)))
    failed = False
    nodes = [node(i) for i in range(1, 62)]
    subs = [{"mode": "all", "name": "综合", "id": 1}, {"mode": "tags", "name": "备用线路", "tags": ["备用"], "id": 2}]

    def route(r):
        path = urlsplit(r.request.url).path
        if path == "/":
            return r.fulfill(path=WEB / "index.html", headers={"Content-Security-Policy": "default-src 'self'; img-src 'self' data:"})
        if path in ("/assets/styles.css", "/assets/app.js"):
            return r.fulfill(path=WEB / path.split("/")[-1])
        if path == "/api/nodes" and failed:
            return r.fulfill(status=503, json={"error": "稍后再试"})
        if path == "/api/relays/3/wireguard":
            line = r.request.post_data_json["line"]
            return r.fulfill(json={"config": f"[Interface] test-{line}", "expires": 2000000000,
                "qr": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/a6sAAAAASUVORK5CYII="})
        if path == "/api/relays":
            if r.request.method == "GET":
                return r.fulfill(json={"address": "relay.test:34567"})
            data = r.request.post_data_json
            mutations.append((path, data))
            if not data["id"]:
                subs.insert(0, {"id": 3, "mode": "relay", "name": data["name"], "relayExpires": 1900000000, "relayCount": 2})
                return r.fulfill(json={"id": 3, "added": 2, "results": [
                    {"line": 1, "kind": "http"}, {"line": 2, "reason": "格式无效"}, {"line": 3, "kind": "socks5"}]})
            subs[0]["relayCount"] = 3
            return r.fulfill(json={"id": 3, "added": 1, "results": [{"line": 1, "kind": "http"}]})
        if r.request.method != "GET":
            mutations.append((path, r.request.post_data_json))
            return r.fulfill(json={})
        response = {
            "/api/nodes": nodes, "/api/subscriptions": subs, "/api/session": {"authenticated": True},
            "/api/nodes/test-tags": {"running": False}, "/api/node-settings": {},
        }.get(path)
        if response is None:
            return r.abort()
        return r.fulfill(json=response)

    page.route("**/*", route)
    page.goto("https://workspace.test/")
    find = page.locator
    rows = find("#node-rows tr")
    expect(rows).to_have_count(25)
    expect(find("#node-count")).to_have_text("61")
    expect(find("#pending-count")).to_have_text("10")
    for width in [1360, 1081, 920, 768, 721, 530, 390, 360, 320]:
        page.set_viewport_size({"width": width, "height": 824})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
        if width in [1360, 390] and os.getenv("UI_PREVIEW"):
            page.screenshot(path=Path(os.environ["UI_PREVIEW"]) / f"RXControl-{width}.png")
    expect(find("#scheme-filter")).to_be_hidden()
    expect(find("#test-tags-button")).to_be_hidden()
    find("#filters-toggle").click()
    find("#scheme-filter").select_option("trojan")
    find("#filters-toggle").click()
    expect(find("#filters-toggle")).to_contain_text("(1)")
    find("#reset-filters").click()
    expect(find("#filters-toggle")).to_have_text("筛选")
    find("#actions-toggle").click()
    expect(find("#test-tags-button")).to_be_visible()
    find("#actions-toggle").click()
    page.set_viewport_size({"width": 1360, "height": 824})
    find("[data-health=offline]").click()
    expect(rows).to_have_count(11)
    find("#node-sort").select_option("longest")
    expect(rows.first.locator("time").last).to_have_attribute("datetime", "2026-12-02T00:00:00Z")
    find("#node-search").fill("东京 TROJAN")
    expect(rows).to_have_count(1)
    expect(rows.first).to_contain_text("线路 37")
    find("#clash-filter").select_option("yes")
    expect(find("#node-empty")).to_be_visible()
    find("#node-empty-action").click()
    expect(rows).to_have_count(25)
    find("#node-sort").select_option("slow")
    expect(rows.first).to_contain_text("ms")
    find("#reset-filters").click()
    find("#select-all").check()
    expect(find("#selected-count")).to_have_text("已选 25 项")
    find("#select-filtered").click()
    expect(find("#selected-count")).to_contain_text("已选 61 项")
    find("#next-page").click()
    expect(rows.first).to_contain_text("线路 26")
    expect(find("#select-all")).to_be_checked()
    find("#select-all").uncheck()
    expect(find("#selected-count")).to_contain_text("本页外 36 项")
    find("#clear-selection").click()
    find("#node-search").fill("edge-29.")
    find("#select-all").check()
    find("#create-selected").click()
    expect(find("#subscription-preview")).to_contain_text("1 个节点")
    find("#picker-search").fill("edge-51.")
    find("#picker-search").press("Enter")
    find("#picker-select").click()
    expect(find("#subscription-preview")).to_contain_text("2 个节点")
    find("#picker-clear").click()
    find("#subscription-form input[name=name]").fill("测试")
    find("#subscription-form [type=submit]").click()
    expect(find("#subscription-list article")).to_have_count(2)
    assert mutations == [("/api/subscriptions", {"mode": "selected", "name": "测试", "nodeIds": [29], "tags": []})]
    find("#subscription-mode").select_option("tags")
    expect(find("#subscription-list article")).to_have_count(1)
    find("#subscription-search").fill("不存在")
    find("#subscription-empty-action").click()
    expect(find("#subscription-list article")).to_have_count(2)
    page.set_viewport_size({"width": 360, "height": 780})
    find("#create-relay").click()
    expect(find("#relay-submit")).to_be_enabled()
    expect(find("#relay-status")).to_contain_text("relay.test")
    assert find("#relay-dialog").evaluate("e => e.scrollWidth <= e.clientWidth")
    find("#relay-form textarea").fill("proxy.test:1234:a:pw\ninvalid\nproxy.test:1234:b:pw")
    find("#relay-submit").click()
    expect(find("#relay-summary")).to_contain_text("已添加 2 条")
    expect(find("#relay-form textarea")).to_have_value("invalid")
    find("#relay-form textarea").fill("proxy.test:1234:c:pw")
    find("#relay-submit").click()
    expect(find("#relay-dialog")).to_be_hidden()
    assert mutations[-1][1]["id"] == 3 and mutations[-2][1]["mode"] == "auto"
    find("#subscription-mode").select_option("relay")
    expect(find("#subscription-list article")).to_have_count(1)
    expect(find("#subscription-list")).to_contain_text("3 条 Hysteria2")
    find("#subscription-list").get_by_text("WireGuard 扫码").click()
    expect(find("#wg-qr")).to_be_visible()
    expect(find("#wg-line option")).to_have_count(3)
    assert find("#wg-dialog").evaluate("e => e.scrollWidth <= e.clientWidth")
    find("#wg-line").select_option("2")
    expect(find("#wg-download")).to_be_enabled()
    with page.expect_download() as saved:
        find("#wg-download").click()
    assert saved.value.suggested_filename == "RXC-3-2.conf"
    assert saved.value.path().read_text() == "[Interface] test-2"
    find("#wg-dialog .icon-button").click()
    expect(find("#wg-qr")).not_to_have_attribute("src", "data:image/png.*")
    expect(find("#wg-download")).to_be_disabled()
    find("#subscription-list").get_by_text("追加线路").click()
    expect(find("#relay-form textarea")).to_have_value("")
    find("#relay-close").click()
    page.set_viewport_size({"width": 1360, "height": 824})
    find("[data-page=nodes]").click()
    expect(find("#workspace")).to_have_attribute("aria-busy", "false")
    failed = True
    find("#refresh-node-health").click()
    expect(find("#load-error")).to_contain_text("上次加载")
    expect(rows.first).to_contain_text("线路 29")
    failed = False
    nodes.clear()
    find("#retry-load").click()
    expect(find("#node-empty-title")).to_have_text("还没有节点")
    expect(find("#create-selected")).to_be_disabled()
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=os.getenv("UI_CHROMIUM_CHANNEL"))
        run(browser)
        browser.close()
        print("RXControl workspace regression passed")
