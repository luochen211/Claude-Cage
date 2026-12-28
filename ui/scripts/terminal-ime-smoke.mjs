// Replay IME direct commits against the workbench and inspect what the shell receives.
import assert from "node:assert/strict";
import { createWorkbench } from "./workbench-fixture.mjs";

for (const platform of ["Linux x86_64", "MacIntel", "Win32"]) {
  const inputs = [];
  const { browser, page, errors } = await createWorkbench({
    mockWebSockets: false,
    async beforeNavigate(page) {
      await page.addInitScript(platform => {
        Object.defineProperty(navigator, "platform", { value: platform });
      }, platform);
      await page.routeWebSocket("**/api/**", socket => {
        if (!socket.url().includes("/terminals/")) return socket.close();
        socket.onMessage(message => {
          const { type, data } = JSON.parse(message);
          if (type === "input") {
            inputs.push(data);
            if (inputs.join("").endsWith("t\r")) socket.send(Buffer.from("INPUT_DONE"));
          }
        });
        socket.send(Buffer.from("$ "));
      });
    },
  });
  try {
    await page.getByRole("button", { name: "启动 Cage 环境", exact: true }).click();
    await page.getByRole("button", { name: "新建终端", exact: true }).first().click();
    await page.getByRole("menuitem", { name: "普通终端", exact: true }).click();
    await page.getByText("$", { exact: true }).first().waitFor();
    const textarea = page.locator(".xterm-helper-textarea");
    await textarea.focus();
    await textarea.evaluate(async el => {
      const key = (type, key, keyCode, options = { shiftKey: true }) => el.dispatchEvent(new KeyboardEvent(type, {
        key, keyCode, ...options, bubbles: true, cancelable: true, composed: true,
      }));
      const commit = data => {
        const init = { inputType: "insertText", data, bubbles: true, composed: true };
        el.dispatchEvent(new InputEvent("beforeinput", init));
        el.value += data;
        el.dispatchEvent(new InputEvent("input", init));
      };
      for (const [order, mark] of [
        ["input-first", "（"],
        ["keydown-first", "）"],
        ["modifier-after-keydown", "？"],
      ]) {
        if (order === "modifier-after-keydown") key("keydown", "Process", 229);
        key("keydown", "Shift", 16);
        if (order === "keydown-first") key("keydown", "Process", 229);
        commit(mark);
        if (order === "input-first") key("keydown", "Process", 229);
        // xterm's keyCode 229 handler reads the textarea on its next timer.
        await new Promise(resolve => setTimeout(resolve, 0));
        key("keyup", "Process", 229);
        key("keyup", "Shift", 16);
      }
      // #1660: replay the WebKit input-source transition captured on macOS.
      // Other platforms commit the same text without this extra keydown.
      const composition = (type, data) => el.dispatchEvent(new CompositionEvent(type, {
        data, bubbles: true, composed: true,
      }));
      const prefix = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "gi");
      el.value = prefix + "gi";
      await new Promise(resolve => setTimeout(resolve, 0));
      key("keydown", "CapsLock", 20, {});
      if (/Mac/i.test(navigator.platform)) key("keydown", "Unidentified", 0, { isComposing: true });
      el.value = prefix;
      el.dispatchEvent(new InputEvent("input", {
        inputType: "deleteCompositionText", isComposing: true, bubbles: true, composed: true,
      }));
      el.value = prefix + "gi";
      el.dispatchEvent(new InputEvent("input", {
        inputType: "insertFromComposition", data: "gi", isComposing: true, bubbles: true, composed: true,
      }));
      composition("compositionend", "gi");
      key("keyup", "CapsLock", 20, {});
      await new Promise(resolve => setTimeout(resolve, 0));

      // WebKit can deliver the final beforeinput either side of compositionend.
      // Chromium's constructor discards the WebKit-only inputType.
      const finish = (data, endFirst = false) => {
        const event = (type, cancelable = false) => Object.defineProperty(
          new InputEvent(type, { data, isComposing: true, bubbles: true, composed: true, cancelable }),
          "inputType", { value: "insertFromComposition" },
        );
        if (endFirst) composition("compositionend", data);
        if (!el.dispatchEvent(event("beforeinput", true))) return;
        el.value += data;
        el.dispatchEvent(event("input"));
        if (!endFirst) composition("compositionend", data);
      };
      if (/^Linux/.test(navigator.platform)) {
        // #1165: Fcitx can commit without compositionstart. Intentional
        // repetitions must arrive twice, even when the payloads match.
        for (const text of ["你好 ", "世界", "世界"]) {
          key("keydown", "Unidentified", 229, {});
          finish(text);
          await new Promise(resolve => setTimeout(resolve, 0));
          key("keyup", "Unidentified", 229, {});
        }
      }
      for (const [text, endFirst] of [["中文", false], ["拼音", true]]) {
        key("keydown", "Process", 229, {});
        composition("compositionstart", "");
        composition("compositionupdate", text);
        await new Promise(resolve => setTimeout(resolve, 0));
        key("keydown", "Process", 229, { isComposing: true });
        finish(text, endFirst);
        await new Promise(resolve => setTimeout(resolve, 0));
        key("keyup", "Process", 229, {});
      }

      // Fast commit followed immediately by Enter before xterm's setTimeout(0):
      // 1) Abbreviated preedit ("z") replaced by a longer candidate ("测试长词")
      //    must not truncate to the stale _compositionPosition.end (length 1).
      const beforeLong = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "z");
      el.value = beforeLong + "z";
      await new Promise(resolve => setTimeout(resolve, 0));
      el.value = beforeLong + "测试长词";
      composition("compositionend", "测试长词");
      key("keydown", "Enter", 13, {});
      key("keyup", "Enter", 13, {});
      await new Promise(resolve => setTimeout(resolve, 0));

      // 2) Rapid composition commit without waiting for compositionupdate's
      //    setTimeout(0) followed immediately by Enter must not drop the word.
      const beforeRapid = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "速打");
      el.value = beforeRapid + "速打";
      composition("compositionend", "速打");
      key("keydown", "Enter", 13, {});
      key("keyup", "Enter", 13, {});
      await new Promise(resolve => setTimeout(resolve, 0));

      // 3) Composition commit followed immediately (before setTimeout(0)) by
      //    a direct 229 punctuation commit, and then a chained composition.
      const beforePunct = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "连打");
      el.value = beforePunct + "连打";
      await new Promise(resolve => setTimeout(resolve, 0));
      composition("compositionend", "连打");
      key("keydown", "Process", 229, {});
      commit("，");
      key("keyup", "Process", 229, {});

      // No timer tick before a new composition owns the textarea.
      const beforeChain = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "第一");
      el.value = beforeChain + "第一";
      await new Promise(resolve => setTimeout(resolve, 0));
      composition("compositionend", "第一");
      key("keydown", "Process", 229, {});
      composition("compositionstart", "");
      composition("compositionupdate", "第二");
      el.value += "第二";
      composition("compositionend", "第二");
      key("keydown", "Enter", 13, {});
      key("keyup", "Enter", 13, {});
      await new Promise(resolve => setTimeout(resolve, 0));
      key("keyup", "Process", 229, {});

      // A cancelled preedit sends no text, even right before another key.
      const beforeCancel = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "qu");
      el.value = beforeCancel + "qu";
      el.value = beforeCancel;
      composition("compositionend", "");

      // 4) Composition commit followed immediately (before setTimeout(0)) by
      //    Backspace must flush the committed word first, then emit DEL.
      const beforeBs = el.value;
      composition("compositionstart", "");
      composition("compositionupdate", "回删");
      el.value = beforeBs + "回删";
      composition("compositionend", "回删");
      key("keydown", "Backspace", 8, {});
      key("keyup", "Backspace", 8, {});
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    await page.keyboard.press("t");
    await page.keyboard.press("Enter");
    await page.locator(".xterm-rows").getByText(/INPUT_DONE/).waitFor();
    const preeditStyle = await textarea.evaluate(async el => {
      el.dispatchEvent(new CompositionEvent("compositionstart", { data: "", bubbles: true, composed: true }));
      el.dispatchEvent(new CompositionEvent("compositionupdate", { data: "w s m", bubbles: true, composed: true }));
      await new Promise(resolve => setTimeout(resolve, 0));
      const view = document.querySelector(".terminal-host .xterm .composition-view");
      const probe = document.createElement("span");
      probe.style.backgroundColor = "var(--terminal-bg, var(--paper))";
      probe.style.color = "var(--terminal-fg, var(--ink))";
      document.body.appendChild(probe);
      const expected = {
        backgroundColor: getComputedStyle(probe).backgroundColor,
        color: getComputedStyle(probe).color,
      };
      probe.remove();
      const actual = view ? {
        active: view.classList.contains("active"),
        backgroundColor: getComputedStyle(view).backgroundColor,
        color: getComputedStyle(view).color,
        textDecorationLine: getComputedStyle(view).textDecorationLine,
      } : null;
      el.dispatchEvent(new CompositionEvent("compositionend", { data: "", bubbles: true, composed: true }));
      return { expected, actual };
    });
    assert.ok(preeditStyle.actual?.active, `${platform}: composition view should be active during preedit`);
    assert.equal(preeditStyle.actual.backgroundColor, preeditStyle.expected.backgroundColor, `${platform}: preedit background should match terminal theme`);
    assert.equal(preeditStyle.actual.color, preeditStyle.expected.color, `${platform}: preedit foreground should match terminal theme`);
    assert.equal(preeditStyle.actual.textDecorationLine, "underline", `${platform}: preedit should use underline instead of inverted block`);
    const direct = platform.startsWith("Linux") ? "你好 世界世界" : "";
    assert.equal(inputs.join(""), "（）？gi" + direct + "中文拼音测试长词\r速打\r连打，第一第二\r回删\x7ft\r", platform);
    assert.deepEqual(errors, []);
    console.log(platform, "IME direct commits and ordinary input reached the shell once per key.");
  } finally { await browser.close(); }
}
