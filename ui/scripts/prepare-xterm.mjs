// Backport xtermjs/xterm.js#6200 and fix CompositionHelper rapid-commit races
// in the ESM bundle shipped in @xterm/xterm 6.0.0:
// 1. A modifier alone must preserve the gate used to deduplicate IME input (#6200).
// 2. Pass the CompositionEvent to compositionend and flush pending composition
//    text using the live textarea length (falling back to event.data) instead of
//    the stale async _compositionPosition.end when another key, 229 direct
//    commit, or new composition arrives before setTimeout(0).
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const packageRoot = new URL("../node_modules/@xterm/xterm/", import.meta.url);
const manifest = JSON.parse(readFileSync(new URL("package.json", packageRoot), "utf8"));
const source = readFileSync(new URL(manifest.module, packageRoot), "utf8");

const keyDownOriginal = "_keyDown(e){if(this._keyDownHandled=!1,this._keyDownSeen=!0,";
const compEndListenerOriginal = 'this._register(L(this.textarea,"compositionend",()=>this._compositionHelper.compositionend()))';
const compHelperOriginal =
  'compositionstart(){this._isComposing=!0,this._compositionPosition.start=this._textarea.value.length,this._compositionView.textContent="",this._dataAlreadySent="",this._compositionView.classList.add("active")}' +
  'compositionupdate(t){this._compositionView.textContent=t.data,this.updateCompositionElements(),setTimeout(()=>{this._compositionPosition.end=this._textarea.value.length},0)}' +
  'compositionend(){this._finalizeComposition(!0)}' +
  'keydown(t){if(this._isComposing||this._isSendingComposition){if(t.keyCode===20||t.keyCode===229||t.keyCode===16||t.keyCode===17||t.keyCode===18)return!1;this._finalizeComposition(!1)}return t.keyCode===229?(this._handleAnyTextareaChanges(),!1):!0}' +
  '_finalizeComposition(t){if(this._compositionView.classList.remove("active"),this._isComposing=!1,t){let e={start:this._compositionPosition.start,end:this._compositionPosition.end};this._isSendingComposition=!0,setTimeout(()=>{if(this._isSendingComposition){this._isSendingComposition=!1;let i;e.start+=this._dataAlreadySent.length,this._isComposing?i=this._textarea.value.substring(e.start,this._compositionPosition.start):i=this._textarea.value.substring(e.start),i.length>0&&this._coreService.triggerDataEvent(i,!0)}},0)}else{this._isSendingComposition=!1;let e=this._textarea.value.substring(this._compositionPosition.start,this._compositionPosition.end);this._coreService.triggerDataEvent(e,!0)}}';

if (
  manifest.version !== "6.0.0" ||
  source.split(keyDownOriginal).length !== 2 ||
  source.split(compEndListenerOriginal).length !== 2 ||
  source.split(compHelperOriginal).length !== 2
) {
  throw new Error("Review the xterm IME patches when updating @xterm/xterm (upstream #6200 and CompositionHelper)");
}

const keyDownReplacement = `_keyDown(e){
  this._keyDownHandled = false;
  if (![16, 17, 18, 91, 92, 93, 224].includes(e.keyCode) && e.key !== "Meta") {
    this._keyDownSeen = true;
  }
  if (`;

const compEndListenerReplacement =
  'this._register(L(this.textarea,"compositionend",e=>this._compositionHelper.compositionend(e)))';

const compHelperReplacement = `compositionstart(){
  if (this._isSendingComposition) this._finalizeComposition(false);
  this._isComposing = true;
  this._compositionPosition.start = this._textarea.value.length;
  this._compositionPosition.end = this._textarea.value.length;
  this._compositionView.textContent = "";
  this._dataAlreadySent = "";
  this._pendingCompositionData = "";
  this._compositionView.classList.add("active");
}
compositionupdate(t){
  this._compositionView.textContent = t.data;
  this.updateCompositionElements();
  this._compositionPosition.end = this._textarea.value.length;
  setTimeout(() => {
    if (this._isComposing) this._compositionPosition.end = this._textarea.value.length;
  }, 0);
}
compositionend(t){
  this._pendingCompositionData = typeof t?.data === "string" ? t.data : "";
  this._finalizeComposition(true);
}
keydown(t){
  if (this._isComposing) {
    if (t.keyCode === 20 || t.keyCode === 229 || t.keyCode === 16 || t.keyCode === 17 || t.keyCode === 18) return false;
    this._finalizeComposition(false);
  } else if (this._isSendingComposition) {
    if (t.keyCode === 20 || t.keyCode === 16 || t.keyCode === 17 || t.keyCode === 18) return false;
    this._finalizeComposition(false);
  }
  return t.keyCode === 229 ? (this._handleAnyTextareaChanges(), false) : true;
}
_finalizeComposition(t){
  if (this._sendTimer) {
    clearTimeout(this._sendTimer);
    this._sendTimer = null;
  }
  const wasSending = this._isSendingComposition;
  this._compositionView.classList.remove("active");
  this._isComposing = false;
  if (t) {
    const start = this._compositionPosition.start;
    const pending = this._pendingCompositionData || "";
    this._isSendingComposition = true;
    this._sendTimer = setTimeout(() => {
      this._sendTimer = null;
      if (!this._isSendingComposition) return;
      this._isSendingComposition = false;
      const from = start + this._dataAlreadySent.length;
      let data = this._isComposing
        ? this._textarea.value.substring(from, this._compositionPosition.start)
        : this._textarea.value.substring(from);
      if (!data && pending && !this._isComposing && !this._dataAlreadySent) data = pending;
      this._pendingCompositionData = "";
      if (data.length > 0) this._coreService.triggerDataEvent(data, true);
    }, 0);
  } else {
    this._isSendingComposition = false;
    const from = this._compositionPosition.start + this._dataAlreadySent.length;
    const end = wasSending ? this._textarea.value.length : Math.max(this._compositionPosition.end, this._textarea.value.length);
    let data = this._textarea.value.substring(from, end);
    if (!data && this._pendingCompositionData && !this._dataAlreadySent) data = this._pendingCompositionData;
    this._pendingCompositionData = "";
    this._dataAlreadySent = "";
    if (data.length > 0) this._coreService.triggerDataEvent(data, true);
  }
}`;

const patched = source
  .replace(keyDownOriginal, keyDownReplacement)
  .replace(compEndListenerOriginal, compEndListenerReplacement)
  .replace(compHelperOriginal, compHelperReplacement)
  .replace("//# sourceMappingURL=xterm.mjs.map", "");

const generated = new URL("../.generated/", import.meta.url);
mkdirSync(generated, { recursive: true });
writeFileSync(new URL("xterm.mjs", generated), patched);
