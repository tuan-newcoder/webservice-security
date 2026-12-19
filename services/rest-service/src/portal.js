(function () {
  "use strict";

  const TOKEN_KEY = "payhub_token";
  const state = {
    user: null,
    flash: null,
  };

  function getToken() {
    try {
      return localStorage.getItem(TOKEN_KEY) || "";
    } catch {
      return "";
    }
  }

  function setToken(token) {
    try {
      if (token) {
        localStorage.setItem(TOKEN_KEY, token);
      } else {
        localStorage.removeItem(TOKEN_KEY);
      }
    } catch {
      // Ignore storage failures in restricted contexts.
    }
  }

  function clearSession() {
    setToken("");
    state.user = null;
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [key, val] of Object.entries(attrs)) {
        if (val === undefined || val === null) continue;
        if (key === "className") {
          node.className = val;
        } else if (key === "text") {
          node.textContent = String(val);
        } else if (key === "htmlFor") {
          node.htmlFor = val;
        } else if (key === "on" && typeof val === "object") {
          for (const [evt, fn] of Object.entries(val)) {
            node.addEventListener(evt, fn);
          }
        } else if (key in node && key !== "type" && key !== "list") {
          node[key] = val;
        } else {
          node.setAttribute(key, String(val));
        }
      }
    }
    if (children) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === undefined || child === null || child === false) continue;
        node.appendChild(
          child instanceof Node ? child : document.createTextNode(String(child))
        );
      }
    }
    return node;
  }

  function formatVnd(amount) {
    const num = Number(amount);
    if (!Number.isFinite(num)) return "0 ₫";
    return new Intl.NumberFormat("vi-VN").format(num) + " ₫";
  }

  function formatDate(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString("vi-VN");
  }

  function escapeXml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  function getXmlTagText(xmlDoc, localName) {
    const all = xmlDoc.getElementsByTagName("*");
    for (let i = 0; i < all.length; i += 1) {
      const node = all[i];
      const name = node.localName || node.nodeName.split(":").pop();
      if (name === localName) {
        return (node.textContent || "").trim();
      }
    }
    return "";
  }

  function alertBox(kind, message) {
    if (!message) return null;
    return el("div", { className: "alert alert-" + kind, text: message });
  }

  function navLink(label, href, currentPath) {
    const isActive =
      currentPath === href ||
      (href === "/transactions" && currentPath.startsWith("/transactions/")) ||
      (href === "/wallet" && (currentPath === "/" || currentPath === "/wallet"));
    return el("a", {
      href,
      className: "nav-item" + (isActive ? " active" : ""),
      text: label,
      "data-route": "1",
    });
  }

  function kvRow(label, value) {
    return [
      el("div", { className: "kv-key", text: label }),
      el("div", { className: "kv-val" }, value instanceof Node ? value : String(value ?? "-")),
    ];
  }

  function statusPill(status) {
    const upper = String(status || "").toUpperCase();
    let cls = "status-pill ";
    if (upper === "COMPLETED" || upper === "PAID" || upper === "VERIFIED") {
      cls += "pill-ok";
    } else if (upper === "ADMIN") {
      cls += "pill-role";
    } else {
      cls += "pill-pending";
    }
    return el("span", { className: cls, text: status || "-" });
  }

  async function apiJson(path, options) {
    const opts = Object.assign({ method: "GET" }, options || {});
    const headers = Object.assign({}, opts.headers || {});
    const token = getToken();
    if (token) {
      headers.Authorization = "Bearer " + token;
    }
    if (opts.body !== undefined && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(path, {
      method: opts.method,
      headers,
      body: opts.body,
    });
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data };
  }

  async function syncProfile() {
    const token = getToken();
    if (!token) {
      state.user = null;
      return { status: 0, ok: false, data: {} };
    }
    const res = await apiJson("/api/users/profile");
    if (res.ok && res.data && res.data.profile) {
      state.user = res.data.profile;
    } else if (res.status === 401) {
      clearSession();
    }
    return res;
  }

  function navigate(path, flash) {
    if (flash !== undefined) {
      state.flash = flash;
    }
    if (window.location.pathname !== path) {
      window.history.pushState({}, "", path);
    }
    renderRoute();
  }

  async function handleLogout() {
    try {
      if (getToken()) {
        await apiJson("/api/auth/logout", { method: "POST" });
      }
    } catch {
      // Clear local session regardless of network failure.
    }
    clearSession();
    navigate("/login", { kind: "info", text: "Bạn đã đăng xuất khỏi PayHub." });
  }

  function renderNavbar(currentPath) {
    const navLinks = document.getElementById("nav-links");
    const navUser = document.getElementById("nav-user-area");
    if (!navLinks || !navUser) return;

    const authed = Boolean(getToken() && state.user);
    if (authed) {
      const links = [
        navLink("Ví của tôi", "/wallet", currentPath),
        navLink("Chuyển tiền", "/transfer", currentPath),
        navLink("Giao dịch", "/transactions", currentPath),
        navLink("Hóa đơn", "/invoices", currentPath),
        navLink("Hồ sơ", "/profile", currentPath),
      ];
      if (String(state.user.role || "").toLowerCase() === "admin") {
        links.push(navLink("Quản trị", "/admin", currentPath));
      }
      navLinks.replaceChildren(...links);

      const displayName = state.user.full_name || state.user.username || "Người dùng";
      const initials = displayName.trim().slice(0, 1).toUpperCase() || "P";
      navUser.replaceChildren(
        el("span", { className: "avatar", text: initials }),
        el("span", { className: "user-name", text: displayName }),
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Đăng xuất",
          on: { click: handleLogout },
        })
      );
    } else {
      navLinks.replaceChildren(
        navLink("Đăng nhập", "/login", currentPath),
        navLink("Tra cứu hóa đơn", "/invoices", currentPath)
      );
      navUser.replaceChildren();
    }
  }

  function consumeFlash() {
    const f = state.flash;
    state.flash = null;
    return f ? alertBox(f.kind, f.text) : null;
  }

  function buildTxTable(transactions) {
    if (!transactions || transactions.length === 0) {
      return el("p", { className: "text-muted", text: "Chưa có giao dịch nào." });
    }
    const tbody = el(
      "tbody",
      null,
      transactions.map((tx) =>
        el("tr", null, [
          el("td", null, el("a", { href: "/transactions/" + tx.id, text: "#" + tx.id, "data-route": "1" })),
          el("td", { text: tx.sender_account }),
          el("td", { text: tx.receiver_account }),
          el("td", { text: formatVnd(tx.amount) }),
          el("td", null, statusPill(tx.status)),
          el("td", { className: "text-muted", text: formatDate(tx.created_at) }),
          el(
            "td",
            { className: "text-right" },
            el("a", {
              href: "/transactions/" + tx.id,
              className: "btn btn-secondary btn-sm",
              text: "Chi tiết",
              "data-route": "1",
            })
          ),
        ])
      )
    );
    return el("table", null, [
      el(
        "thead",
        null,
        el("tr", null, [
          el("th", { text: "Mã GD" }),
          el("th", { text: "Người gửi" }),
          el("th", { text: "Người nhận" }),
          el("th", { text: "Số tiền" }),
          el("th", { text: "Trạng thái" }),
          el("th", { text: "Thời gian" }),
          el("th", { className: "text-right", text: "Biên lai" }),
        ])
      ),
      tbody,
    ]);
  }

  function renderLogin(root) {
    const msgSlot = el("div");
    const flashNode = consumeFlash();
    if (flashNode) msgSlot.appendChild(flashNode);

    const usernameInput = el("input", {
      id: "login-username",
      name: "username",
      type: "text",
      autocomplete: "username",
      placeholder: "Nhập tên đăng nhập",
      required: true,
    });
    const passwordInput = el("input", {
      id: "login-password",
      name: "password",
      type: "password",
      autocomplete: "current-password",
      placeholder: "Nhập mật khẩu",
      required: true,
    });
    const submitBtn = el("button", {
      type: "submit",
      className: "btn btn-block",
      text: "Đăng nhập",
    });

    const form = el(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            msgSlot.replaceChildren();
            submitBtn.disabled = true;
            submitBtn.textContent = "Đang đăng nhập...";
            try {
              const res = await apiJson("/api/auth/login", {
                method: "POST",
                body: JSON.stringify({
                  username: usernameInput.value,
                  password: passwordInput.value,
                }),
              });
              if (res.ok && res.data && res.data.token) {
                setToken(res.data.token);
                state.user = res.data.user || null;
                navigate("/wallet");
                return;
              }
              const errMsg =
                (res.data && (res.data.error || res.data.message)) ||
                "Đăng nhập thất bại (HTTP " + res.status + ").";
              msgSlot.replaceChildren(alertBox("error", errMsg));
            } catch {
              msgSlot.replaceChildren(
                alertBox("error", "Không thể kết nối máy chủ PayHub.")
              );
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = "Đăng nhập";
            }
          },
        },
      },
      [
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "login-username", text: "Tên đăng nhập" }),
          usernameInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "login-password", text: "Mật khẩu" }),
          passwordInput,
        ]),
        submitBtn,
      ]
    );

    root.replaceChildren(
      el("div", { className: "auth-wrap" }, [
        el("div", { className: "card" }, [
          el("h1", { className: "page-title", text: "Đăng nhập PayHub" }),
          el("p", {
            className: "page-sub",
            text: "Ví điện tử & Cổng thanh toán trực tuyến",
          }),
          msgSlot,
          form,
          el("p", { className: "text-muted mt-12" }, [
            "Đối tác cần kiểm tra chứng từ? ",
            el("a", {
              href: "/invoices",
              text: "Tra cứu hóa đơn điện tử",
              "data-route": "1",
            }),
          ]),
        ]),
      ])
    );
  }

  async function renderWallet(root) {
    const profileRes = await syncProfile();
    if (!profileRes.ok || !state.user) {
      clearSession();
      navigate("/login", {
        kind: "error",
        text: "Vui lòng đăng nhập để truy cập ví PayHub.",
      });
      return;
    }

    const txRes = await apiJson("/api/transactions");
    const txs = txRes.ok && Array.isArray(txRes.data.transactions)
      ? txRes.data.transactions
      : [];
    const profile = state.user;

    const flashNode = consumeFlash();
    const children = [];
    if (flashNode) children.push(flashNode);

    children.push(el("h1", { className: "page-title", text: "Ví của tôi" }));
    children.push(
      el("p", {
        className: "page-sub",
        text: "Xin chào " + (profile.full_name || profile.username) + ", chúc bạn giao dịch an toàn.",
      })
    );

    children.push(
      el("div", { className: "card balance-card" }, [
        el("div", { className: "balance-label", text: "Số dư khả dụng" }),
        el("div", { className: "balance-amount", text: formatVnd(profile.balance) }),
        el("div", {
          className: "balance-meta",
          text:
            "Tài khoản: @" +
            profile.username +
            " • Mã ví: " +
            (profile.public_id || "-"),
        }),
        el("div", { className: "actions-row" }, [
          el("a", {
            href: "/transfer",
            className: "btn btn-light",
            text: "Chuyển tiền ngay",
            "data-route": "1",
          }),
          el("a", {
            href: "/transactions",
            className: "btn btn-secondary",
            text: "Lịch sử giao dịch",
            "data-route": "1",
          }),
          el("a", {
            href: "/invoices",
            className: "btn btn-secondary",
            text: "Tra cứu hóa đơn",
            "data-route": "1",
          }),
        ]),
      ])
    );

    children.push(
      el("div", { className: "card" }, [
        el("div", { className: "card-header" }, [
          el("h2", { className: "card-title", text: "Giao dịch gần đây" }),
          el("a", { href: "/transactions", text: "Xem tất cả", "data-route": "1" }),
        ]),
        buildTxTable(txs.slice(0, 5)),
      ])
    );

    root.replaceChildren(...children);
  }

  async function renderTransfer(root) {
    const profileRes = await syncProfile();
    if (!profileRes.ok || !state.user) {
      clearSession();
      navigate("/login", { kind: "error", text: "Vui lòng đăng nhập để chuyển tiền." });
      return;
    }

    const msgSlot = el("div");
    const balanceVal = el("strong", { text: formatVnd(state.user.balance) });
    const toInput = el("input", {
      id: "tx-to",
      name: "to_username",
      type: "text",
      placeholder: "Nhập tên đăng nhập người nhận",
      required: true,
    });
    const amountInput = el("input", {
      id: "tx-amount",
      name: "amount",
      type: "number",
      step: "1000",
      placeholder: "Ví dụ: 500000",
      required: true,
    });
    const memoInput = el("input", {
      id: "tx-memo",
      name: "memo",
      type: "text",
      placeholder: "Ví dụ: Thanh toán tiền ăn trưa",
    });
    const submitBtn = el("button", {
      type: "submit",
      className: "btn",
      text: "Xác nhận chuyển tiền",
    });

    const form = el(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            msgSlot.replaceChildren();
            submitBtn.disabled = true;
            submitBtn.textContent = "Đang xử lý...";
            try {
              const payload = {
                to_username: toInput.value.trim(),
                amount: Number(amountInput.value),
              };
              const memoVal = memoInput.value.trim();
              if (memoVal) payload.memo = memoVal;
              const res = await apiJson("/api/transactions/transfer", {
                method: "POST",
                body: JSON.stringify(payload),
              });
              if (res.ok) {
                if (res.data.new_balance !== undefined) {
                  state.user.balance = res.data.new_balance;
                  balanceVal.textContent = formatVnd(res.data.new_balance);
                }
                const successBanner = el("div", { className: "alert alert-success" }, [
                  "Chuyển tiền thành công! Mã giao dịch #" + res.data.transaction_id + ". ",
                  el("a", {
                    href: "/transactions/" + res.data.transaction_id,
                    text: "Xem biên lai",
                    "data-route": "1",
                  }),
                ]);
                msgSlot.replaceChildren(successBanner);
                amountInput.value = "";
                memoInput.value = "";
              } else {
                const err =
                  (res.data && (res.data.error || res.data.message)) ||
                  "Giao dịch không thành công (HTTP " + res.status + ").";
                msgSlot.replaceChildren(alertBox("error", err));
              }
            } catch {
              msgSlot.replaceChildren(
                alertBox("error", "Không thể kết nối máy chủ giao dịch.")
              );
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = "Xác nhận chuyển tiền";
            }
          },
        },
      },
      [
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "tx-to", text: "Người nhận (Tên đăng nhập)" }),
          toInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "tx-amount", text: "Số tiền (VND)" }),
          amountInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "tx-memo", text: "Nội dung chuyển tiền" }),
          memoInput,
        ]),
        el("div", { className: "actions-row" }, [
          submitBtn,
          el("a", {
            href: "/wallet",
            className: "btn btn-secondary",
            text: "Quay lại ví",
            "data-route": "1",
          }),
        ]),
      ]
    );

    root.replaceChildren(
      el("h1", { className: "page-title", text: "Chuyển tiền nội bộ" }),
      el("p", {
        className: "page-sub",
        text: "Chuyển tiền nhanh qua tài khoản PayHub theo thời gian thực.",
      }),
      el("div", { className: "card" }, [
        el("div", { className: "alert alert-info" }, [
          "Số dư khả dụng hiện tại: ",
          balanceVal,
        ]),
        msgSlot,
        form,
      ])
    );
  }

  async function renderTransactions(root) {
    const profileRes = await syncProfile();
    if (!profileRes.ok || !state.user) {
      clearSession();
      navigate("/login", { kind: "error", text: "Vui lòng đăng nhập để xem lịch sử giao dịch." });
      return;
    }

    const txRes = await apiJson("/api/transactions");
    const txs = txRes.ok && Array.isArray(txRes.data.transactions)
      ? txRes.data.transactions
      : [];

    const lookupInput = el("input", {
      id: "lookup-tx-id",
      type: "text",
      placeholder: "Nhập mã giao dịch (ví dụ: 1001)",
      style: "max-width: 260px;",
    });
    const lookupForm = el(
      "form",
      {
        className: "actions-row",
        on: {
          submit: (e) => {
            e.preventDefault();
            const val = lookupInput.value.trim();
            if (val) navigate("/transactions/" + encodeURIComponent(val));
          },
        },
      },
      [
        lookupInput,
        el("button", { type: "submit", className: "btn btn-secondary", text: "Xem biên lai" }),
      ]
    );

    root.replaceChildren(
      el("h1", { className: "page-title", text: "Lịch sử giao dịch" }),
      el("p", {
        className: "page-sub",
        text: "Danh sách các giao dịch thuộc tài khoản của bạn.",
      }),
      el("div", { className: "card" }, [
        el("div", { className: "card-header" }, [
          el("h2", { className: "card-title", text: "Tra cứu biên lai nhanh" }),
          lookupForm,
        ]),
        txRes.ok
          ? buildTxTable(txs)
          : alertBox(
              "error",
              (txRes.data && txRes.data.error) || "Không tải được danh sách giao dịch."
            ),
      ])
    );
  }

  async function renderTransactionDetail(root, txId) {
    if (!getToken()) {
      navigate("/login", { kind: "error", text: "Vui lòng đăng nhập để xem biên lai giao dịch." });
      return;
    }
    await syncProfile();
    const res = await apiJson("/api/transactions/" + encodeURIComponent(txId));

    const header = [
      el("h1", { className: "page-title", text: "Chi tiết giao dịch #" + txId }),
      el("p", { className: "page-sub", text: "Thông tin biên lai điện tử PayHub." }),
    ];

    if (res.status === 401) {
      clearSession();
      navigate("/login", { kind: "error", text: "Phiên đăng nhập không hợp lệ." });
      return;
    }

    if (!res.ok || !res.data || !res.data.transaction) {
      const msg =
        (res.data && (res.data.error || res.data.message)) ||
        "Không thể tải giao dịch #" + txId;
      root.replaceChildren(
        ...header,
        el("div", { className: "card" }, [
          alertBox("error", msg + " (HTTP " + res.status + ")"),
          el("a", {
            href: "/transactions",
            className: "btn btn-secondary",
            text: "Quay lại lịch sử",
            "data-route": "1",
          }),
        ])
      );
      return;
    }

    const tx = res.data.transaction;
    root.replaceChildren(
      ...header,
      el("div", { className: "card" }, [
        el("div", { className: "card-header" }, [
          el("h2", { className: "card-title", text: "Biên lai #" + tx.id }),
          statusPill(tx.status),
        ]),
        el("div", { className: "kv-list" }, [
          ...kvRow("Mã giao dịch", "#" + tx.id + " (" + (tx.public_id || "-") + ")"),
          ...kvRow("Chủ sở hữu (Owner ID)", tx.owner_id),
          ...kvRow("Tài khoản gửi", tx.sender_account),
          ...kvRow("Tài khoản nhận", tx.receiver_account),
          ...kvRow("Số tiền", formatVnd(tx.amount) + " (" + (tx.currency || "VND") + ")"),
          ...kvRow("Ghi chú", tx.secret_memo || "(Không có)"),
          ...kvRow("Thời gian", formatDate(tx.created_at)),
        ]),
        el("div", { className: "actions-row mt-12" }, [
          el("a", {
            href: "/transactions",
            className: "btn btn-secondary",
            text: "Quay lại lịch sử",
            "data-route": "1",
          }),
        ]),
      ])
    );
  }

  async function renderProfile(root) {
    const profileRes = await syncProfile();
    if (!profileRes.ok || !state.user) {
      clearSession();
      navigate("/login", { kind: "error", text: "Vui lòng đăng nhập để xem hồ sơ." });
      return;
    }

    const p = state.user;
    const msgSlot = el("div");
    const fullNameInput = el("input", {
      id: "prof-fullname",
      name: "full_name",
      type: "text",
      value: p.full_name || "",
      required: true,
    });
    const emailInput = el("input", {
      id: "prof-email",
      name: "email",
      type: "email",
      value: p.email || "",
      required: true,
    });
    const phoneInput = el("input", {
      id: "prof-phone",
      name: "phone",
      type: "text",
      value: p.phone || "",
    });
    const submitBtn = el("button", {
      type: "submit",
      className: "btn",
      text: "Lưu thay đổi",
    });

    const summaryGrid = el("div", { className: "kv-list" });
    function fillSummary(prof) {
      summaryGrid.replaceChildren(
        ...kvRow("Tên đăng nhập", prof.username),
        ...kvRow("Mã khách hàng", prof.public_id || "-"),
        ...kvRow("Loại tài khoản", prof.role || "customer"),
        ...kvRow("Số dư hiện tại", formatVnd(prof.balance)),
        ...kvRow("Ngày tạo", formatDate(prof.created_at))
      );
    }
    fillSummary(p);

    const form = el(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            msgSlot.replaceChildren();
            submitBtn.disabled = true;
            submitBtn.textContent = "Đang lưu...";
            try {
              const payload = {
                full_name: fullNameInput.value.trim(),
                email: emailInput.value.trim(),
              };
              const phoneVal = phoneInput.value.trim();
              if (phoneVal) payload.phone = phoneVal;
              const res = await apiJson("/api/users/profile", {
                method: "PUT",
                body: JSON.stringify(payload),
              });
              if (res.ok && res.data && res.data.profile) {
                state.user = Object.assign({}, state.user, res.data.profile);
                fillSummary(state.user);
                renderNavbar("/profile");
                msgSlot.replaceChildren(
                  alertBox("success", "Cập nhật thông tin hồ sơ thành công.")
                );
              } else {
                const err =
                  (res.data && (res.data.error || res.data.message)) ||
                  "Không thể cập nhật hồ sơ (HTTP " + res.status + ").";
                msgSlot.replaceChildren(alertBox("error", err));
              }
            } catch {
              msgSlot.replaceChildren(
                alertBox("error", "Không thể kết nối máy chủ hồ sơ.")
              );
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = "Lưu thay đổi";
            }
          },
        },
      },
      [
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "prof-fullname", text: "Họ và tên" }),
          fullNameInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "prof-email", text: "Email" }),
          emailInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "prof-phone", text: "Số điện thoại" }),
          phoneInput,
        ]),
        submitBtn,
      ]
    );

    root.replaceChildren(
      el("h1", { className: "page-title", text: "Hồ sơ cá nhân" }),
      el("p", {
        className: "page-sub",
        text: "Quản lý thông tin liên hệ và định danh tài khoản PayHub.",
      }),
      el("div", { className: "grid-2" }, [
        el("div", { className: "card" }, [
          el("div", { className: "card-header" }, [
            el("h2", { className: "card-title", text: "Thông tin tài khoản" }),
          ]),
          summaryGrid,
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "card-header" }, [
            el("h2", { className: "card-title", text: "Chỉnh sửa thông tin" }),
          ]),
          msgSlot,
          form,
        ]),
      ])
    );
  }

  async function renderInvoices(root) {
    if (getToken() && !state.user) {
      await syncProfile();
    }

    const msgSlot = el("div");
    const resultSlot = el("div");
    const partnerInput = el("input", {
      id: "inv-partner",
      name: "partnerCode",
      type: "text",
      placeholder: "Ví dụ: BANK_VN_01",
      required: true,
    });
    const invoiceInput = el("input", {
      id: "inv-id",
      name: "invoiceId",
      type: "text",
      placeholder: "Ví dụ: INV-2026-001",
      required: true,
    });
    const submitBtn = el("button", {
      type: "submit",
      className: "btn",
      text: "Tra cứu hóa đơn",
    });

    const form = el(
      "form",
      {
        on: {
          submit: async (e) => {
            e.preventDefault();
            msgSlot.replaceChildren();
            resultSlot.replaceChildren();
            submitBtn.disabled = true;
            submitBtn.textContent = "Đang tra cứu...";

            const partnerCode = partnerInput.value.trim();
            const invoiceId = invoiceInput.value.trim();
            const soapEnvelope =
              '<?xml version="1.0" encoding="UTF-8"?>\n' +
              '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:pay="http://payhub.vn/partner/soap">\n' +
              "  <soapenv:Header/>\n" +
              "  <soapenv:Body>\n" +
              "    <pay:GetInvoiceRequest>\n" +
              "      <pay:partnerCode>" + escapeXml(partnerCode) + "</pay:partnerCode>\n" +
              "      <pay:invoiceId>" + escapeXml(invoiceId) + "</pay:invoiceId>\n" +
              "    </pay:GetInvoiceRequest>\n" +
              "  </soapenv:Body>\n" +
              "</soapenv:Envelope>";

            try {
              const res = await fetch("/soap/invoice", {
                method: "POST",
                headers: {
                  "Content-Type": "text/xml; charset=utf-8",
                  SOAPAction: "GetInvoice",
                },
                body: soapEnvelope,
              });
              const xmlText = await res.text();
              const doc = new DOMParser().parseFromString(xmlText, "text/xml");
              const faultStr = getXmlTagText(doc, "faultstring");
              if (!res.ok || faultStr) {
                msgSlot.replaceChildren(
                  alertBox(
                    "error",
                    faultStr || "Tra cứu hóa đơn thất bại (HTTP " + res.status + ")."
                  )
                );
                return;
              }

              const respId = getXmlTagText(doc, "invoiceId");
              const respPartner = getXmlTagText(doc, "partnerCode");
              const respAmount = getXmlTagText(doc, "amount");
              const respCurrency = getXmlTagText(doc, "currency") || "VND";
              const respStatus = getXmlTagText(doc, "status");
              const respSettledAt = getXmlTagText(doc, "settledAt");
              const respMessage = getXmlTagText(doc, "message");

              resultSlot.replaceChildren(
                el("div", { className: "card" }, [
                  el("div", { className: "card-header" }, [
                    el("h2", { className: "card-title", text: "Kết quả tra cứu hóa đơn" }),
                    statusPill(respStatus),
                  ]),
                  el("div", { className: "kv-list" }, [
                    ...kvRow("Mã hóa đơn", respId || invoiceId),
                    ...kvRow("Mã đối tác", respPartner || partnerCode),
                    ...kvRow("Số tiền", formatVnd(respAmount) + " (" + respCurrency + ")"),
                    ...kvRow("Thời gian đối soát", respSettledAt || "-"),
                    ...kvRow("Ghi chú", respMessage || "-"),
                  ]),
                ])
              );
            } catch {
              msgSlot.replaceChildren(
                alertBox("error", "Không thể kết nối dịch vụ hóa đơn điện tử.")
              );
            } finally {
              submitBtn.disabled = false;
              submitBtn.textContent = "Tra cứu hóa đơn";
            }
          },
        },
      },
      [
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "inv-partner", text: "Mã đối tác (Partner Code)" }),
          partnerInput,
        ]),
        el("div", { className: "form-group" }, [
          el("label", { htmlFor: "inv-id", text: "Mã hóa đơn (Invoice ID)" }),
          invoiceInput,
        ]),
        submitBtn,
      ]
    );

    root.replaceChildren(
      el("h1", { className: "page-title", text: "Tra cứu hóa đơn điện tử" }),
      el("p", {
        className: "page-sub",
        text: "Cổng đối soát hóa đơn dành cho đối tác ngân hàng và doanh nghiệp.",
      }),
      el("div", { className: "card" }, [msgSlot, form]),
      resultSlot
    );
  }

  async function renderAdmin(root) {
    if (!getToken()) {
      navigate("/login", { kind: "error", text: "Vui lòng đăng nhập để tiếp tục." });
      return;
    }
    await syncProfile();
    const res = await apiJson("/api/admin/audit");

    const title = el("h1", { className: "page-title", text: "Quản trị hệ thống" });
    const sub = el("p", {
      className: "page-sub",
      text: "Kiểm toán danh sách tài khoản và số dư toàn hệ thống PayHub.",
    });

    if (!res.ok || !res.data || !Array.isArray(res.data.users)) {
      const msg =
        (res.data && (res.data.error || res.data.message)) ||
        "Bạn không có quyền truy cập trang quản trị hệ thống.";
      const fallbackLink = res.status === 401
        ? el("a", {
            href: "/login",
            className: "btn btn-secondary",
            text: "Đăng nhập lại",
            "data-route": "1",
          })
        : el("a", {
            href: "/wallet",
            className: "btn btn-secondary",
            text: "Quay lại ví",
            "data-route": "1",
          });
      root.replaceChildren(
        title,
        sub,
        el("div", { className: "card" }, [
          alertBox("error", msg + " (HTTP " + res.status + ")"),
          fallbackLink,
        ])
      );
      return;
    }

    const tbody = el(
      "tbody",
      null,
      res.data.users.map((u) =>
        el("tr", null, [
          el("td", { text: "#" + u.id }),
          el("td", { text: u.public_id || "-" }),
          el("td", { text: u.username }),
          el("td", { text: u.full_name }),
          el("td", { text: u.email }),
          el("td", null, statusPill(u.role)),
          el("td", { className: "text-right", text: formatVnd(u.balance) }),
        ])
      )
    );

    const ab = res.data.accessed_by;
    const actorText =
      typeof ab === "string"
        ? ab
        : ab && typeof ab === "object"
          ? (ab.username || "unknown") + " (" + (ab.role || "-") + ")"
          : "-";

    root.replaceChildren(
      title,
      sub,
      el("div", { className: "card" }, [
        el("div", { className: "alert alert-info", text: "Xác thực bởi: " + actorText }),
        el("table", null, [
          el(
            "thead",
            null,
            el("tr", null, [
              el("th", { text: "ID" }),
              el("th", { text: "Mã KH" }),
              el("th", { text: "Tài khoản" }),
              el("th", { text: "Họ tên" }),
              el("th", { text: "Email" }),
              el("th", { text: "Vai trò" }),
              el("th", { className: "text-right", text: "Số dư" }),
            ])
          ),
          tbody,
        ]),
      ])
    );
  }

  async function renderRoute() {
    const root = document.getElementById("app-root");
    if (!root) return;

    const path = window.location.pathname || "/";
    if (getToken() && !state.user) {
      await syncProfile();
    }
    renderNavbar(path);

    if (path === "/invoices") {
      await renderInvoices(root);
      return;
    }
    if (path === "/login") {
      if (getToken() && state.user) {
        navigate("/wallet");
        return;
      }
      renderLogin(root);
      return;
    }
    if (path === "/") {
      if (getToken()) {
        await renderWallet(root);
      } else {
        renderLogin(root);
      }
      return;
    }
    if (path === "/wallet") {
      await renderWallet(root);
      return;
    }
    if (path === "/transfer") {
      await renderTransfer(root);
      return;
    }
    if (path === "/transactions") {
      await renderTransactions(root);
      return;
    }
    if (path.startsWith("/transactions/")) {
      const txId = decodeURIComponent(path.slice("/transactions/".length));
      await renderTransactionDetail(root, txId);
      return;
    }
    if (path === "/profile") {
      await renderProfile(root);
      return;
    }
    if (path === "/admin") {
      await renderAdmin(root);
      return;
    }

    root.replaceChildren(
      el("div", { className: "card" }, [
        el("h1", { className: "page-title", text: "Không tìm thấy trang (404)" }),
        el("p", { className: "page-sub", text: "Đường dẫn bạn truy cập không tồn tại." }),
        el("a", { href: "/", className: "btn", text: "Về trang chủ", "data-route": "1" }),
      ])
    );
  }

  document.addEventListener("click", (e) => {
    const link = e.target && e.target.closest ? e.target.closest('a[data-route="1"]') : null;
    if (!link) return;
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    const href = link.getAttribute("href");
    if (href) navigate(href);
  });

  window.addEventListener("popstate", () => {
    renderRoute();
  });

  renderRoute();
})();
