// Agent Inspecto - Vault management page (local extension page only).
//
// Values reach this page only through chrome.runtime messages to the
// background worker (inspecto-vault-ui), one entry at a time on an
// explicit confirmed Reveal click, or all at once on an explicit
// confirmed Export click that turns them into a local .xlsx download.
// Nothing here talks to the relay, and nothing is logged. Entry names
// and values are rendered with textContent only, never innerHTML.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };

  var state = {
    entries: [],          // metadata only: {name, kind, updatedAt}
    locked: false,
    pinSet: false,
    corrupted: false,
    revealed: {},         // name -> {text, isJson, timer}
    confirmReveal: null,  // name awaiting plain-secrets confirmation
    confirmDelete: null,  // name awaiting delete confirmation
    editing: null,        // originalName being edited, "" for add
    editorInitialValue: "",
  };

  function send(action, extra) {
    var msg = { type: "inspecto-vault-ui", action: action };
    if (extra) {
      for (var k in extra) msg[k] = extra[k];
    }
    return chrome.runtime.sendMessage(msg).then(function (resp) {
      if (!resp) throw new Error("No reply from the extension worker.");
      return resp;
    });
  }

  function setStatus(text, cls) {
    var el = $("status");
    el.textContent = text || "";
    el.className = "status" + (cls ? " " + cls : "");
  }

  function valueToText(value) {
    if (typeof value === "string") {
      return { text: value, isJson: false };
    }
    return { text: JSON.stringify(value, null, 2), isJson: true };
  }

  function hideRevealed(name) {
    var r = state.revealed[name];
    if (r && r.timer) clearTimeout(r.timer);
    delete state.revealed[name];
  }

  function clearAllRevealed() {
    Object.keys(state.revealed).forEach(hideRevealed);
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(label, cls, onClick) {
    var b = el("button", cls || "small", label);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
  }

  function fmtUpdated(ts) {
    if (!ts) return "updated: unknown";
    var d = new Date(ts);
    return isNaN(d) ? "updated: unknown"
      : "updated " + d.toLocaleString();
  }

  function render() {
    $("lockedPanel").hidden = !state.locked;
    $("corruptedPanel").hidden = !state.corrupted;
    $("lockBtn").hidden = !(state.pinSet && !state.locked);
    var usable = !state.locked && !state.corrupted;
    $("addBtn").disabled = !usable;
    $("exportBtn").disabled = !usable || !state.entries.length;
    $("toolbar").hidden = !usable;

    var query = $("search").value.trim().toLowerCase();
    var shown = state.entries.filter(function (e) {
      return !query || e.name.toLowerCase().includes(query) ||
        String(e.kind).toLowerCase().includes(query);
    });
    $("count").textContent = usable
      ? shown.length + " of " + state.entries.length + " entries" : "";

    var rows = $("rows");
    rows.textContent = "";
    rows.hidden = !usable;
    if (!usable) return;
    if (!shown.length) {
      rows.appendChild(el("div", "empty", state.entries.length
        ? "No entries match the filter."
        : "Vault is empty. Add an entry, or store one through your agent."));
      return;
    }
    shown.forEach(function (entry) {
      rows.appendChild(renderRow(entry));
    });
  }

  function renderRow(entry) {
    var row = el("div", "row");

    var left = el("div");
    left.appendChild(el("div", "name", entry.name));
    var meta = el("div", "meta");
    meta.appendChild(el("span", "kind", entry.kind || "secret"));
    meta.appendChild(document.createTextNode(fmtUpdated(entry.updatedAt)));
    left.appendChild(meta);
    row.appendChild(left);

    var middle = el("div");
    var revealed = state.revealed[entry.name];
    if (revealed) {
      middle.appendChild(el("code", "revealed", revealed.text));
    } else {
      middle.appendChild(el("span", "masked", "••••••••"));
    }
    row.appendChild(middle);

    var actions = el("div", "row-actions");
    if (revealed) {
      actions.appendChild(button("Copy", "small", function () {
        copyText(revealed.text);
      }));
      actions.appendChild(button("Hide", "small", function () {
        hideRevealed(entry.name);
        render();
      }));
    } else {
      actions.appendChild(button("Reveal", "small", function () {
        state.confirmReveal = entry.name;
        state.confirmDelete = null;
        render();
      }));
    }
    actions.appendChild(button("Edit", "small", function () {
      openEditor(entry);
    }));
    actions.appendChild(button("Delete", "small danger", function () {
      state.confirmDelete = entry.name;
      state.confirmReveal = null;
      render();
    }));
    row.appendChild(actions);

    if (state.confirmReveal === entry.name) {
      var box = el("div", "expand");
      box.appendChild(el("div", null,
        "Show the plain secret for \"" + entry.name +
        "\" on screen? Anyone who can see this screen can read it. " +
        "It hides again after 30 seconds."));
      var acts = el("div", "form-actions");
      acts.appendChild(button("Show plain secret", "primary small",
        function () { doReveal(entry.name); }));
      acts.appendChild(button("Cancel", "small", function () {
        state.confirmReveal = null;
        render();
      }));
      box.appendChild(acts);
      row.appendChild(box);
    }
    if (state.confirmDelete === entry.name) {
      var dbox = el("div", "expand dangerbox");
      dbox.appendChild(el("div", null,
        "Delete \"" + entry.name + "\" permanently? " +
        "This cannot be undone."));
      var dacts = el("div", "form-actions");
      dacts.appendChild(button("Delete entry", "primary small",
        function () { doDelete(entry.name); }));
      dacts.appendChild(button("Cancel", "small", function () {
        state.confirmDelete = null;
        render();
      }));
      dbox.appendChild(dacts);
      row.appendChild(dbox);
    }
    return row;
  }

  function copyText(text) {
    function done() { setStatus("Copied to clipboard.", "ok"); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {
        setStatus("Copy was blocked by the browser.", "err");
      });
    } else {
      setStatus("Clipboard is not available here.", "err");
    }
  }

  function refresh() {
    return send("list").then(function (resp) {
      if (!resp.ok) throw new Error(resp.error || "Could not load vault.");
      state.entries = resp.entries || [];
      state.locked = Boolean(resp.locked);
      state.pinSet = Boolean(resp.pinSet);
      state.corrupted = Boolean(resp.corrupted);
      if (state.locked || state.corrupted) clearAllRevealed();
      render();
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
    });
  }

  function doReveal(name) {
    state.confirmReveal = null;
    // confirmPlaintext is sent only from this confirmed click; the
    // worker refuses reveal/export without it.
    send("reveal", { name: name, confirmPlaintext: true })
      .then(function (resp) {
        if (!resp.ok) throw new Error(resp.error || "Reveal failed.");
        var v = valueToText(resp.value);
        hideRevealed(name);
        v.timer = setTimeout(function () {
          hideRevealed(name);
          render();
        }, 30000);
        state.revealed[name] = v;
        setStatus("Showing \"" + name + "\" - hides in 30 seconds.");
        render();
      })
      .catch(function (e) {
        setStatus(String((e && e.message) || e), "err");
        render();
      });
  }

  function doDelete(name) {
    state.confirmDelete = null;
    send("delete", { name: name }).then(function (resp) {
      if (!resp.ok) throw new Error(resp.error || "Delete failed.");
      hideRevealed(name);
      state.entries = resp.entries || state.entries;
      setStatus("Deleted \"" + name + "\".", "ok");
      render();
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
      render();
    });
  }

  function openEditor(entry) {
    state.editing = entry ? entry.name : "";
    $("editorTitle").textContent = entry
      ? "Edit entry" : "Add entry";
    $("editName").value = entry ? entry.name : "";
    $("editKind").value = entry ? (entry.kind || "secret") : "secret";
    var revealed = entry && state.revealed[entry.name];
    $("editValue").value = revealed ? revealed.text : "";
    $("editJson").checked = Boolean(revealed && revealed.isJson);
    state.editorInitialValue = $("editValue").value;
    $("editValueHint").textContent = entry
      ? (revealed
          ? "Current value shown because you revealed it. Edit and Save to replace it."
          : "Leave blank to keep the current value (it is not shown). Type a new value to replace it.")
      : "The secret value. Tick JSON for card/profile/totp objects.";
    $("editorPanel").hidden = false;
    $("exportPanel").hidden = true;
    $("editName").focus();
  }

  function closeEditor() {
    state.editing = null;
    $("editorPanel").hidden = true;
    $("editValue").value = "";
    state.editorInitialValue = "";
  }

  function doSave() {
    var name = $("editName").value.trim();
    var kind = $("editKind").value.trim() || "secret";
    var text = $("editValue").value;
    if (!name) {
      setStatus("Entry name is required.", "err");
      return;
    }
    var isAdd = state.editing === "";
    var valueChanged = text !== state.editorInitialValue;
    if (isAdd && !text) {
      setStatus("A new entry needs a value.", "err");
      return;
    }
    var msg = { name: name, kind: kind };
    if (!isAdd) msg.originalName = state.editing;
    if (valueChanged) {
      if ($("editJson").checked) {
        try {
          msg.value = JSON.parse(text);
        } catch (e) {
          setStatus("Value is not valid JSON: " + e.message, "err");
          return;
        }
      } else {
        msg.value = text;
      }
    }
    send("save", msg).then(function (resp) {
      if (!resp.ok) throw new Error(resp.error || "Save failed.");
      if (!isAdd && state.editing !== name) hideRevealed(state.editing);
      if (valueChanged) hideRevealed(name);
      state.entries = resp.entries || state.entries;
      closeEditor();
      setStatus("Saved \"" + name + "\".", "ok");
      render();
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
    });
  }

  function doExport() {
    // Only reached from the plain-secrets warning confirmation.
    send("export", { confirmPlaintext: true }).then(function (resp) {
      if (!resp.ok) throw new Error(resp.error || "Export failed.");
      var entries = resp.entries || [];
      var bytes = window.InspectoVaultXlsx.buildVaultXlsx(entries);
      entries = null;
      var blob = new Blob([bytes], { type:
        "application/vnd.openxmlformats-officedocument." +
        "spreadsheetml.sheet" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url;
      a.download = "inspecto-vault-" +
        new Date().toISOString().slice(0, 10) + ".xlsx";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
      $("exportPanel").hidden = true;
      setStatus("Plain Excel file downloaded. Store it somewhere " +
        "safe or delete it when done.", "ok");
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
    });
  }

  $("addBtn").addEventListener("click", function () { openEditor(null); });
  $("exportBtn").addEventListener("click", function () {
    $("exportPanel").hidden = false;
    closeEditor();
  });
  $("exportCancelBtn").addEventListener("click", function () {
    $("exportPanel").hidden = true;
  });
  $("exportConfirmBtn").addEventListener("click", doExport);
  $("saveBtn").addEventListener("click", doSave);
  $("editorCancelBtn").addEventListener("click", closeEditor);
  $("search").addEventListener("input", render);
  $("unlockBtn").addEventListener("click", function () {
    var pin = $("pinInput").value;
    $("pinInput").value = "";
    send("unlock", { pin: pin }).then(function (resp) {
      if (!resp.ok) throw new Error(resp.error || "Unlock failed.");
      setStatus("Vault unlocked.", "ok");
      return refresh();
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
    });
  });
  $("pinInput").addEventListener("keydown", function (e) {
    if (e.key === "Enter") $("unlockBtn").click();
  });
  $("lockBtn").addEventListener("click", function () {
    clearAllRevealed();
    closeEditor();
    $("exportPanel").hidden = true;
    send("lock").then(function () {
      setStatus("Vault locked.");
      return refresh();
    }).catch(function (e) {
      setStatus(String((e && e.message) || e), "err");
    });
  });
  // Leaving the page drops every revealed value from memory/DOM.
  window.addEventListener("pagehide", clearAllRevealed);

  refresh();
})();
