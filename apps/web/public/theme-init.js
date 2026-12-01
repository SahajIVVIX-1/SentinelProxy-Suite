// Applies the stored theme before first paint (no flash). Dark is the default.
(function () {
    var dark = true;
    try {
        var t = localStorage.getItem("sentinel-theme");
        if (t === "light") dark = false;
        else if (t === "system") dark = matchMedia("(prefers-color-scheme: dark)").matches;
    } catch {
        /* storage unavailable: keep dark */
    }
    document.documentElement.classList.toggle("dark", dark);
})();
