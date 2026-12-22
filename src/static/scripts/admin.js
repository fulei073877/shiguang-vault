"use strict";
/* exported BASE_URL, _post, _delete */

function getBaseUrl() {
    // If the base URL is `https://vaultwarden.example.com/base/path/admin/`,
    // `window.location.href` should have one of the following forms:
    //
    // - `https://vaultwarden.example.com/base/path/admin`
    // - `https://vaultwarden.example.com/base/path/admin/#/some/route[?queryParam=...]`
    //
    // We want to get to just `https://vaultwarden.example.com/base/path`.
    const pathname = window.location.pathname;
    const adminPos = pathname.indexOf("/admin");
    const newPathname = pathname.substring(0, adminPos != -1 ? adminPos : pathname.length);
    return `${window.location.origin}${newPathname}`;
}
const BASE_URL = getBaseUrl();

function reload() {
    // Reload the page by setting the exact same href
    // Using window.location.reload() could cause a repost.
    window.location = window.location.href;
}

/* ============ 应用内提示层（替代浏览器原生 alert / confirm / prompt） ============ */

// 右下角浮层提示，自动消失
function sgToast(text, type) {
    if (!text) {
        return;
    }
    let wrap = document.getElementById("sg-toast-wrap");
    if (!wrap) {
        wrap = document.createElement("div");
        wrap.id = "sg-toast-wrap";
        wrap.style.cssText = "position:fixed;right:18px;bottom:18px;z-index:1080;display:flex;flex-direction:column;gap:10px;max-width:min(420px,calc(100vw - 36px))";
        document.body.appendChild(wrap);
    }
    const ok = type !== "error";
    const toast = document.createElement("div");
    toast.style.cssText = [
        "padding:12px 16px",
        "border-radius:12px",
        "font-size:14px",
        "line-height:1.55",
        "white-space:pre-wrap",
        "word-break:break-word",
        "box-shadow:0 10px 30px rgba(15,23,42,.18)",
        "border:1px solid " + (ok ? "#bbf7d0" : "#fecaca"),
        "background:" + (ok ? "#f0fdf4" : "#fef2f2"),
        "color:" + (ok ? "#166534" : "#991b1b")
    ].join(";");
    toast.textContent = text;
    wrap.appendChild(toast);
    setTimeout(() => {
        toast.remove();
    }, 4200);
}

// 通用对话框：确认、输入都用它，返回 Promise
function sgDialog(options) {
    const opts = options || {};
    return new Promise(resolve => {
        const mask = document.createElement("div");
        mask.style.cssText = "position:fixed;inset:0;z-index:1090;background:rgba(15,23,42,.45);display:flex;align-items:center;justify-content:center;padding:20px";
        const box = document.createElement("div");
        box.style.cssText = "width:min(400px,100%);background:var(--bs-body-bg,#fff);color:var(--bs-body-color,#0f172a);border:1px solid var(--bs-border-color,#e2e8f0);border-radius:16px;padding:20px;box-shadow:0 24px 60px rgba(15,23,42,.25)";

        const title = document.createElement("div");
        title.textContent = opts.title || "确认操作";
        title.style.cssText = "font-size:16px;font-weight:600;margin-bottom:10px";
        box.appendChild(title);

        const text = document.createElement("div");
        text.textContent = opts.message || "";
        text.style.cssText = "font-size:14px;line-height:1.6;color:var(--bs-secondary-color,#475569);word-break:break-all";
        box.appendChild(text);

        let field = null;
        if (opts.input) {
            field = document.createElement("input");
            field.type = "text";
            field.className = "form-control";
            field.style.marginTop = "12px";
            field.placeholder = opts.input.placeholder || "";
            box.appendChild(field);
        }

        const row = document.createElement("div");
        row.style.cssText = "display:flex;justify-content:flex-end;gap:10px;margin-top:18px";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "btn btn-outline-secondary";
        cancel.textContent = opts.cancelText || "取消";
        const ok = document.createElement("button");
        ok.type = "button";
        ok.className = "btn " + (opts.danger ? "btn-danger" : "btn-primary");
        ok.textContent = opts.okText || "确定";
        row.appendChild(cancel);
        row.appendChild(ok);
        box.appendChild(row);

        mask.appendChild(box);
        document.body.appendChild(mask);

        const close = value => {
            mask.remove();
            resolve(value);
        };
        cancel.addEventListener("click", () => close(field ? null : false));
        ok.addEventListener("click", () => close(field ? field.value.trim() : true));
        mask.addEventListener("keydown", event => {
            if (event.key === "Escape") {
                close(field ? null : false);
            }
        });
        if (field) {
            field.addEventListener("keydown", event => {
                if (event.key === "Enter") {
                    event.preventDefault();
                    close(field.value.trim());
                }
            });
        }
        setTimeout(() => {
            (field || ok).focus();
        }, 30);
    });
}

function sgConfirm(message, options) {
    const opts = options || {};
    return sgDialog({
        title: opts.title || "确认操作",
        message: message,
        okText: opts.okText || "确定",
        cancelText: opts.cancelText,
        danger: opts.danger
    });
}

function sgPrompt(message, options) {
    const opts = options || {};
    return sgDialog({
        title: opts.title || "请输入",
        message: message,
        input: { placeholder: opts.placeholder || "" },
        okText: opts.okText || "确定",
        cancelText: opts.cancelText
    });
}

function msg(text, reload_page = true, is_error = false) {
    if (text) {
        // 操作成功后页面会重新加载，把提示暂存到 sessionStorage，加载完再弹出来
        try {
            sessionStorage.setItem("sg-flash", JSON.stringify({ text: text, type: is_error ? "error" : "ok" }));
        } catch (e) { /* 隐私模式下可能不可写，忽略 */ }
        if (!reload_page) {
            sgToast(text, is_error ? "error" : "ok");
        }
    }
    reload_page && reload();
}

function _fetch(method, url, successMsg, errMsg, body, reload_page = true) {
    let respStatus;
    let respStatusText;
    fetch(url, {
        method: method,
        body: body,
        mode: "same-origin",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" }
    }).then(resp => {
        if (resp.ok) {
            msg(successMsg, reload_page, false);
            // Abuse the catch handler by setting error to false and continue
            return Promise.reject({ error: false });
        }
        respStatus = resp.status;
        respStatusText = resp.statusText;
        return resp.text();
    }).then(respText => {
        try {
            const respJson = JSON.parse(respText);
            if (respJson.errorModel && respJson.errorModel.message) {
                return respJson.errorModel.message;
            } else {
                return Promise.reject({ body: `${respStatus} - ${respStatusText}\n\nUnknown error`, error: true });
            }
        } catch (e) {
            return Promise.reject({ body: `${respStatus} - ${respStatusText}\n\n[Catch] ${e}`, error: true });
        }
    }).then(apiMsg => {
        msg(`${errMsg}\n${apiMsg}`, reload_page, true);
    }).catch(e => {
        if (e.error === false) { return true; }
        else { msg(`${errMsg}\n${e.body}`, reload_page, true); }
    });
}

function _post(url, successMsg, errMsg, body, reload_page = true) {
    return _fetch("POST", url, successMsg, errMsg, body, reload_page);
}

function _delete(url, successMsg, errMsg, body, reload_page = true) {
    return _fetch("DELETE", url, successMsg, errMsg, body, reload_page);
}

// Bootstrap Theme Selector
const getStoredTheme = () => localStorage.getItem("theme");
const setStoredTheme = theme => localStorage.setItem("theme", theme);

const getPreferredTheme = () => {
    const storedTheme = getStoredTheme();
    if (storedTheme) {
        return storedTheme;
    }

    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
};

const setTheme = theme => {
    if (theme === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches) {
        document.documentElement.setAttribute("data-bs-theme", "dark");
    } else {
        document.documentElement.setAttribute("data-bs-theme", theme);
    }
};

setTheme(getPreferredTheme());

const showActiveTheme = (theme, focus = false) => {
    const themeSwitcher = document.querySelector("#bd-theme");

    if (!themeSwitcher) {
        return;
    }

    const themeSwitcherText = document.querySelector("#bd-theme-text");
    const activeThemeIcon = document.querySelector(".theme-icon-active use");
    const btnToActive = document.querySelector(`[data-bs-theme-value="${theme}"]`);
    if (!btnToActive) {
        return;
    }
    const btnIconUse = btnToActive ? btnToActive.querySelector("[data-theme-icon-use]") : null;
    const iconHref = btnIconUse ? btnIconUse.getAttribute("href") || btnIconUse.getAttribute("xlink:href") : null;

    document.querySelectorAll("[data-bs-theme-value]").forEach(element => {
        element.classList.remove("active");
        element.setAttribute("aria-pressed", "false");
    });

    btnToActive.classList.add("active");
    btnToActive.setAttribute("aria-pressed", "true");

    if (iconHref && activeThemeIcon) {
        activeThemeIcon.setAttribute("href", iconHref);
        activeThemeIcon.setAttribute("xlink:href", iconHref);
    }

    const themeSwitcherLabel = `${themeSwitcherText.textContent} (${btnToActive.dataset.bsThemeValue})`;
    themeSwitcher.setAttribute("aria-label", themeSwitcherLabel);

    if (focus) {
        themeSwitcher.focus();
    }
};

window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
    const storedTheme = getStoredTheme();
    if (storedTheme !== "light" && storedTheme !== "dark") {
        setTheme(getPreferredTheme());
    }
});


// onLoad events
document.addEventListener("DOMContentLoaded", (/*event*/) => {
    // 上一页操作完成后暂存的结果提示，加载完在右下角显示
    try {
        const flash = sessionStorage.getItem("sg-flash");
        if (flash) {
            sessionStorage.removeItem("sg-flash");
            const data = JSON.parse(flash);
            sgToast(data.text, data.type);
        }
    } catch (e) { /* 忽略 */ }

    showActiveTheme(getPreferredTheme());

    document.querySelectorAll("[data-bs-theme-value]")
        .forEach(toggle => {
            toggle.addEventListener("click", () => {
                const theme = toggle.getAttribute("data-bs-theme-value");
                setStoredTheme(theme);
                setTheme(theme);
                showActiveTheme(theme, true);
            });
        });

    // get current URL path and assign "active" class to the correct nav-item
    const pathname = window.location.pathname;
    if (pathname === "") return;
    const navItem = document.querySelectorAll(`.navbar-nav .nav-item a[href="${pathname}"]`);
    if (navItem.length === 1) {
        navItem[0].className = navItem[0].className + " active";
        navItem[0].setAttribute("aria-current", "page");
    }
});
