#!/usr/bin/env python3
"""Exercise Docker Hub discovery and Podman deployment through the real browser UI."""

from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any

from selenium import webdriver
from selenium.common.exceptions import StaleElementReferenceException, TimeoutException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select, WebDriverWait


BASE_URL = os.environ.get("HOMEKHELPER_UI_BASE_URL", "http://127.0.0.1:9080")
USERNAME = os.environ.get("HOMEKHELPER_UI_USERNAME", "integration-admin")
PASSWORD = os.environ["HOMEKHELPER_UI_PASSWORD"]
APP_ID = "library-nginx"


def wait_for_text(
    driver: webdriver.Chrome, selector: str, text: str, timeout: int = 45
) -> Any:
    def match(browser: webdriver.Chrome) -> Any:
        for element in browser.find_elements(By.CSS_SELECTOR, selector):
            try:
                if text in element.text and element.is_displayed():
                    return element
            except StaleElementReferenceException:
                continue
        return False

    try:
        return WebDriverWait(driver, timeout).until(match)
    except TimeoutException as error:
        body = driver.find_element(By.TAG_NAME, "body").text[:1200]
        title = driver.find_element(By.ID, "page-title").text
        state = driver.execute_script(
            """
            return {
              visiblePluginIds: typeof visiblePluginIds === 'undefined'
                ? 'undefined' : [...visiblePluginIds],
              pageHeadings: [...document.querySelectorAll('#plugin-page h1, #plugin-page h2')]
                .map(element => element.textContent.trim())
            };
            """
        )
        raise RuntimeError(
            f"Timed out waiting for {selector!r} to contain {text!r}; "
            f"current page title={title!r}, state={state!r}, body={body!r}"
        ) from error


def click_visible_text(driver: webdriver.Chrome, selector: str, text: str) -> None:
    def click(browser: webdriver.Chrome) -> bool:
        return bool(
            browser.execute_script(
                """
                const [selector, text] = arguments;
                const element = [...document.querySelectorAll(selector)].find(candidate =>
                  candidate.textContent.trim() === text && candidate.getClientRects().length > 0);
                if (!element) return false;
                element.click();
                return true;
                """,
                selector,
                text,
            )
        )

    WebDriverWait(driver, 45).until(click)


def api_request(driver: webdriver.Chrome, plugin: str, operation: str, body: dict) -> dict:
    result = driver.execute_async_script(
        """
        const [plugin, operation, body, done] = arguments;
        const csrf = sessionStorage.getItem('homekhelper.csrf');
        fetch(`/api/v1/plugins/${plugin}/operations/${operation}`, {
          method: 'POST', credentials: 'same-origin',
          headers: {'content-type': 'application/json', 'x-csrf-token': csrf || ''},
          body: JSON.stringify(body)
        }).then(async response => done({status: response.status, body: await response.text()}))
          .catch(error => done({status: 0, body: String(error)}));
        """,
        plugin,
        operation,
        body,
    )
    if result["status"] != 200:
        raise RuntimeError(
            f"API verification {plugin}.{operation} returned HTTP {result['status']}: "
            f"{result['body']}"
        )
    return json.loads(result["body"])


def run() -> None:
    options = Options()
    options.binary_location = os.environ.get("HOMEKHELPER_CHROMIUM", "/usr/bin/chromium")
    options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    service = Service(os.environ.get("HOMEKHELPER_CHROMEDRIVER", "/usr/bin/chromedriver"))
    driver = webdriver.Chrome(service=service, options=options)
    driver.set_page_load_timeout(30)
    driver.set_script_timeout(30)
    pinned_image = ""
    pinned_image_preexisting = False
    try:
        driver.get(BASE_URL)
        login = driver.execute_async_script(
            """
            const [username, password, done] = arguments;
            fetch('/api/v1/auth/login', {
              method: 'POST', credentials: 'same-origin',
              headers: {'content-type': 'application/json'},
              body: JSON.stringify({username, password})
            }).then(async response => done({status: response.status, body: await response.text()}))
              .catch(error => done({status: 0, body: String(error)}));
            """,
            USERNAME,
            PASSWORD,
        )
        if login["status"] != 200:
            raise RuntimeError(f"Admin browser login failed: HTTP {login['status']}: {login['body']}")
        driver.refresh()
        click_visible_text(driver, '#nav button[aria-label="Apps"]', "Apps")
        wait_for_text(
            driver,
            "#plugin-page .docker-hub-discovery h2",
            "Discover Docker Hub images",
            timeout=12,
        )

        search_form = driver.find_element(
            By.CSS_SELECTOR, "#plugin-page .docker-hub-discovery form.manager-form"
        )
        query = search_form.find_element(By.NAME, "query")
        query.send_keys("nginx")
        search_form.find_element(By.CSS_SELECTOR, 'button[type="submit"]').click()
        wait_for_text(
            driver,
            "#plugin-page .docker-hub-results .docker-hub-result",
            "library/nginx",
        )
        driver.find_element(
            By.CSS_SELECTOR, '#plugin-page button[aria-label="Choose library/nginx"]'
        ).click()

        selected_form = driver.find_element(
            By.CSS_SELECTOR, "#plugin-page .docker-hub-discovery form.manager-form:nth-of-type(2)"
        )
        tag = selected_form.find_element(By.NAME, "tag")
        tag.clear()
        tag.send_keys("latest")
        Select(selected_form.find_element(By.NAME, "runtime")).select_by_value("podman")
        selected_form.find_element(By.XPATH, './/button[normalize-space()="Resolve immutable digest"]').click()
        pinned = wait_for_text(driver, "#plugin-page .docker-hub-discovery .hint", "Pinned image:")
        pinned_image = pinned.text.split("Pinned image:", 1)[1].strip()
        if not re.fullmatch(r"docker\.io/library/nginx@sha256:[a-fA-F0-9]{64}", pinned_image):
            raise RuntimeError(f"Docker Hub did not produce the expected immutable nginx pin: {pinned_image}")
        pinned_image_preexisting = (
            subprocess.run(
                ["podman", "image", "exists", pinned_image],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            ).returncode
            == 0
        )

        driver.execute_script("window.confirm = () => true;")
        selected_form.find_element(By.XPATH, './/button[normalize-space()="Add to catalog"]').click()
        catalog_card = wait_for_text(
            driver,
            "#plugin-page .app-manager-card",
            "nginx",
        )
        catalog = api_request(driver, "apps.core", "list_catalog", {})
        entry = next((item for item in catalog if item.get("id") == "library-nginx"), None)
        if not entry or entry.get("runtime") != "podman" or entry["package"]["image"] != pinned_image:
            raise RuntimeError(f"Saved catalog definition differs from the browser selection: {entry}")

        click_visible_text(driver, "#plugin-page .app-manager-card button", "Deploy")
        wait_for_text(driver, "#plugin-page .manager-editor h2", "Deploy nginx")
        deploy_form = driver.find_element(By.CSS_SELECTOR, "#plugin-page .manager-editor form.manager-form")
        deploy_form.find_element(By.NAME, "url").send_keys("http://nginx.test")
        driver.execute_script("window.confirm = () => true;")
        deploy_form.find_element(By.XPATH, './/button[normalize-space()="Deploy and start"]').click()
        wait_for_text(driver, "#toast", "Workload deployed and started")

        apps = api_request(driver, "apps.core", "list", {})
        if not any(item.get("id") == "library-nginx" for item in apps):
            raise RuntimeError("Deployment did not publish the expected launcher in Apps")
        workloads = api_request(driver, "containers.podman", "list", {})
        if APP_ID not in json.dumps(workloads):
            raise RuntimeError(f"Podman did not report the deployed workload: {workloads}")
        inspect = subprocess.run(
            ["podman", "inspect", "--format", "{{.State.Running}} {{.Config.Image}}", "library-nginx"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout.strip()
        if not inspect.startswith("true ") or pinned_image not in inspect:
            raise RuntimeError(f"Podman container state/image did not match the UI selection: {inspect}")
        print(f"Browser Docker Hub → Podman deployment passed: {pinned_image}")
        print("Assertions: real Apps navigation, Docker Hub search, repository choice, digest resolution, Podman selection, catalog persistence, launcher creation, live Podman container.")
    finally:
        try:
            if driver.session_id:
                # Use the installed runtime adapter and Apps lifecycle APIs to leave no test
                # workload, launcher, or catalog entry in the guest.
                for operation, body in [
                    ("stop", {"id": "library-nginx"}),
                    ("remove", {"id": "library-nginx"}),
                ]:
                    try:
                        api_request(driver, "containers.podman", operation, body)
                    except Exception:
                        pass
                for operation, body in [
                    ("retire_workload", {"id": "library-nginx"}),
                    ("remove_catalog", {"id": "library-nginx"}),
                ]:
                    try:
                        api_request(driver, "apps.core", operation, body)
                    except Exception:
                        pass
        finally:
            driver.quit()
        if pinned_image:
            subprocess.run(
                ["podman", "rm", "--force", "library-nginx"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if not pinned_image_preexisting:
                subprocess.run(
                    ["podman", "image", "rm", "--force", pinned_image],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
            remaining = subprocess.run(
                ["podman", "inspect", "library-nginx"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if remaining.returncode == 0:
                raise RuntimeError("Test container remained after cleanup.")
            remaining_image = subprocess.run(
                ["podman", "image", "exists", pinned_image],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            image_remains = remaining_image.returncode == 0
            if image_remains != pinned_image_preexisting:
                expected = "remain" if pinned_image_preexisting else "be removed"
                raise RuntimeError(f"Test image did not {expected} after cleanup.")


if __name__ == "__main__":
    run()
