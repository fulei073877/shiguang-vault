"use strict";
/* global DataTable, _post:readable, _delete:readable, BASE_URL:readable, reload:readable */

function deleteUser(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const input_email = prompt(`要删除用户「${email}」，请在下方输入该邮箱确认`);
    if (input_email != null) {
        if (input_email == email) {
            _post(`${BASE_URL}/admin/users/${id}/delete`,
                "用户已删除",
                "删除用户失败"
            );
        } else {
            alert("邮箱不匹配，请重试");
        }
    }
}

function remove2fa(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const confirmed = confirm(`确定要清除「${email}」的两步验证吗？`);
    if (confirmed) {
        _post(`${BASE_URL}/admin/users/${id}/remove-2fa`,
            "两步验证已清除",
            "清除两步验证失败"
        );
    }
}

function deauthUser(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const confirmed = confirm(`确定要注销「${email}」的所有登录会话吗？`);
    if (confirmed) {
        _post(`${BASE_URL}/admin/users/${id}/deauth`,
            "登录会话已注销",
            "注销会话失败"
        );
    }
}

function disableUser(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const confirmed = confirm(`确定要禁用用户「${email}」吗？该操作会同时注销其所有会话。`);
    if (confirmed) {
        _post(`${BASE_URL}/admin/users/${id}/disable`,
            "用户已禁用",
            "禁用用户失败"
        );
    }
}

function enableUser(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const confirmed = confirm(`确定要启用用户「${email}」吗？`);
    if (confirmed) {
        _post(`${BASE_URL}/admin/users/${id}/enable`,
            "用户已启用",
            "启用用户失败"
        );
    }
}

function updateRevisions(event) {
    event.preventDefault();
    event.stopPropagation();
    _post(`${BASE_URL}/admin/users/update_revision`,
        "已通知全部客户端，下次连接时会重新同步",
        "强制同步失败"
    );
}

function inviteUser(event) {
    event.preventDefault();
    event.stopPropagation();
    const email = document.getElementById("inviteEmail");
    const data = JSON.stringify({
        "email": email.value
    });
    email.value = "";
    _post(`${BASE_URL}/admin/invite`,
        "邀请已发送",
        "邀请发送失败",
        data
    );
}

function createUser(event) {
    event.preventDefault();
    event.stopPropagation();
    const email = document.getElementById("createUserEmail");
    const name = document.getElementById("createUserName");
    const password = document.getElementById("createUserPassword");

    if (!email.value.trim()) {
        alert("请填写邮箱");
        return;
    }
    if (password.value.length < 8) {
        alert("初始密码至少 8 位");
        return;
    }

    const data = JSON.stringify({
        "email": email.value.trim(),
        "password": password.value,
        "name": name.value.trim() || null
    });

    _post(`${BASE_URL}/admin/users/create`, "用户已创建，可以直接登录", "创建用户失败", data);
}

function resendUserInvite(event) {
    event.preventDefault();
    event.stopPropagation();
    // 从触发的按钮向上找承载用户信息的祖先元素。
    // 操作按钮已改为下拉菜单，按钮的直接父节点是 <li>，不再带 data 属性，
    // 所以不能用 parentNode，必须用 closest。
    const row = event.target.closest("[data-vw-user-uuid]");
    const id = row ? row.dataset.vwUserUuid : null;
    const email = row ? row.dataset.vwUserEmail : null;
    if (!id || !email) {
        alert("缺少必要参数");
        return false;
    }
    const confirmed = confirm(`确定要重新发送对「${email}」的邀请吗？`);
    if (confirmed) {
        _post(`${BASE_URL}/admin/users/${id}/invite/resend`,
            "邀请邮件已发送",
            "重新发送邀请失败"
        );
    }
}

function initUserTable() {
    document.querySelectorAll("button[vw-remove2fa]").forEach(btn => {
        btn.addEventListener("click", remove2fa);
    });
    document.querySelectorAll("button[vw-deauth-user]").forEach(btn => {
        btn.addEventListener("click", deauthUser);
    });
    document.querySelectorAll("button[vw-delete-user]").forEach(btn => {
        btn.addEventListener("click", deleteUser);
    });
    document.querySelectorAll("button[vw-disable-user]").forEach(btn => {
        btn.addEventListener("click", disableUser);
    });
    document.querySelectorAll("button[vw-enable-user]").forEach(btn => {
        btn.addEventListener("click", enableUser);
    });
    document.querySelectorAll("button[vw-resend-user-invite]").forEach(btn => {
        btn.addEventListener("click", resendUserInvite);
    });

}

// Special sort function to sort dates in ISO format and have anything else as 0
DataTable.ext.type.order["date-iso-pre"] = function (a) {
    let x;
    const sortDate = a.replace(/(<([^>]+)>)/gi, "").trim();
    if (sortDate !== "") {
        const dtParts = sortDate.split(" ");
        const timeParts = (undefined != dtParts[1]) ? dtParts[1].split(":") : ["00", "00", "00"];
        const dateParts = dtParts[0].split("-");
        x = (dateParts[0] + dateParts[1] + dateParts[2] + timeParts[0] + timeParts[1] + ((undefined != timeParts[2]) ? timeParts[2] : 0)) * 1;
        if (isNaN(x)) {
            x = 0;
        }
    } else {
        x = Infinity;
    }
    return x;
};

// onLoad events
document.addEventListener("DOMContentLoaded", (/*event*/) => {
    DataTable.ext.type.detect.unshift(function (data) {
        if (typeof data !== "string") { return null; }
        return data.indexOf("data-sort-type=\"date-iso\"") !== -1
            ? "date-iso"
            : null;
    });

    const columnCount = document.getElementById("users-table").querySelectorAll("thead th").length;
    new DataTable("#users-table", {
        "typeDetect": true,
        "drawCallback": function () {
            initUserTable();
        },
        "stateSave": true,
        "language": {
            "search": "搜索：",
            "lengthMenu": "每页显示 _MENU_ 条",
            "info": "第 _START_ 至 _END_ 条，共 _TOTAL_ 条",
            "infoEmpty": "暂无数据",
            "infoFiltered": "（从 _MAX_ 条中筛选）",
            "zeroRecords": "没有匹配的记录",
            "paginate": { "first": "首页", "last": "末页", "next": "下一页", "previous": "上一页" }
        },
        "responsive": true,
        "lengthMenu": [
            [-1, 2, 5, 10, 25, 50],
            ["全部", 2, 5, 10, 25, 50]
        ],
        "pageLength": -1, // Default show all
        "columnDefs": [{
            "targets": columnCount - 1, // Do not include the last column into the search/order features
            "searchable": false,
            "orderable": false
        }]
    });

    // Add click events for user actions
    initUserTable();

    const btnUpdateRevisions = document.getElementById("updateRevisions");
    if (btnUpdateRevisions) {
        btnUpdateRevisions.addEventListener("click", updateRevisions);
    }
    const btnReload = document.getElementById("reload");
    if (btnReload) {
        btnReload.addEventListener("click", reload);
    }
    const createUserForm = document.getElementById("createUserForm");
    if (createUserForm) {
        createUserForm.addEventListener("submit", createUser);
    }
    const btnInviteUserForm = document.getElementById("inviteUserForm");
    if (btnInviteUserForm) {
        btnInviteUserForm.addEventListener("submit", inviteUser);
    }
});
