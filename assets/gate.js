(function () {
  var LOCAL = "nr.derived-key.v1";
  var SESSION = "nr.derived-key.session";
  var form = document.getElementById("unlock");
  var input = document.getElementById("code");
  var remember = document.getElementById("remember");
  var status = document.getElementById("status");
  var err = document.getElementById("err");
  var lock = document.getElementById("nr-lock");

  function normalizeCode(raw) {
    var text = String(raw || "");
    var out = "";
    for (var i = 0; i < text.length; i++) {
      var code = text.charCodeAt(i);
      if (code === 45 || code === 32 || code === 9 || code === 10 || code === 13) continue;
      if (code >= 97 && code <= 122) code -= 32;
      out += String.fromCharCode(code);
    }
    return out;
  }

  function b64enc(bytes) {
    var bin = "";
    var size = 0x8000;
    for (var i = 0; i < bytes.length; i += size) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + size));
    }
    return btoa(bin);
  }

  function b64dec(text) {
    var bin = atob(text);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function showForm(message) {
    document.documentElement.classList.remove("nr-booting");
    if (form) form.hidden = false;
    if (status) status.hidden = true;
    if (err) {
      if (message) {
        err.hidden = false;
        err.textContent = message;
      } else {
        err.hidden = true;
      }
    }
    if (input) input.focus();
  }

  function readRecord(storage, name) {
    try {
      var text = storage.getItem(name);
      return text ? JSON.parse(text) : null;
    } catch (e) {
      return null;
    }
  }

  function render(html) {
    if (input) input.value = "";
    var paint = function () {
      document.open();
      document.write(html);
      document.close();
      // 공유 링크의 #사건ID 로 바로 이동한다(document.write 뒤에는 브라우저가 스스로 옮기지 않는다).
      if (location.hash && location.hash.length > 1) {
        setTimeout(function () {
          var target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
          if (target) {
            var box = target.querySelector("details");
            if (box) box.open = true;
            target.scrollIntoView({ block: "start" });
          }
        }, 60);
      }
    };
    // 문서를 파싱하는 중에 write 하면 껍데기 뒤에 붙는다. 파싱이 끝난 뒤에 통째로 바꾼다.
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", paint, { once: true });
      return;
    }
    paint();
  }

  function importRaw(b64) {
    return crypto.subtle.importKey("raw", b64dec(b64), { name: "AES-GCM" }, false, ["decrypt"]);
  }

  function derive(password, salt, iterations) {
    return crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    ).then(function (material) {
      return crypto.subtle.deriveBits(
        { name: "PBKDF2", salt: salt, iterations: iterations, hash: "SHA-256" },
        material,
        256
      );
    }).then(function (bits) {
      return crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, true, ["decrypt"]);
    });
  }

  function decryptHtml(key, payload) {
    return crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64dec(payload.iv) },
      key,
      b64dec(payload.ct)
    ).then(function (plain) {
      return new TextDecoder().decode(plain);
    });
  }

  function storeKey(key, payload, persist) {
    return crypto.subtle.exportKey("raw", key).then(function (raw) {
      var record = JSON.stringify({
        salt: payload.salt,
        iter: payload.iter,
        k: b64enc(new Uint8Array(raw))
      });
      sessionStorage.setItem(SESSION, record);
      if (persist) localStorage.setItem(LOCAL, record);
      else localStorage.removeItem(LOCAL);
    });
  }

  function openWith(key, payload, persist) {
    return decryptHtml(key, payload).then(function (html) {
      var saved = persist === null ? Promise.resolve() : storeKey(key, payload, persist);
      return saved.then(function () { render(html); });
    });
  }

  function boot() {
    if (!lock || !form || !window.crypto || !crypto.subtle) {
      showForm("이 브라우저에서는 순위를 열 수 없습니다.");
      return;
    }
    var payload;
    try {
      payload = JSON.parse(lock.textContent || "{}");
    } catch (e) {
      showForm("화면을 열지 못했습니다.");
      return;
    }
    var saved = readRecord(localStorage, LOCAL) || readRecord(sessionStorage, SESSION);
    if (saved && saved.salt === payload.salt && saved.iter === payload.iter && saved.k) {
      importRaw(saved.k).then(function (key) {
        return openWith(key, payload, null);
      }).catch(function () {
        try {
          localStorage.removeItem(LOCAL);
          sessionStorage.removeItem(SESSION);
        } catch (ignore) {}
        showForm("이 기기에 저장된 열쇠로 열지 못했습니다. 접속 코드를 다시 입력해 주세요.");
      });
      return;
    }
    showForm("");
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var code = normalizeCode(input.value);
      if (!code) {
        showForm("접속 코드를 입력해 주세요.");
        return;
      }
      if (err) err.hidden = true;
      status.hidden = false;
      status.textContent = "확인하는 중…";
      var button = form.querySelector("button");
      if (button) button.disabled = true;
      var paint = new Promise(function (resolve) {
        requestAnimationFrame(function () { requestAnimationFrame(resolve); });
      });
      paint.then(function () {
        return derive(code, b64dec(payload.salt), payload.iter);
      }).then(function (key) {
        return openWith(key, payload, !!(remember && remember.checked));
      }).catch(function () {
        if (button) button.disabled = false;
        if (input) input.select();
        showForm("코드가 맞지 않습니다. 다시 입력해 주세요.");
      });
    });
  }

  boot();
})();
