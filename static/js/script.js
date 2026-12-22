button.addEventListener("click", () => {

    const input = form.querySelector(
        `#${button.dataset.toggle}`
    );

    const show = input.type === "password";

    input.type = show ? "text" : "password";

    button.textContent = show ? "Hide" : "Show";

    button.setAttribute(
        "aria-pressed",
        String(show)
    );
});
const file = fileInput.files[0];

const dot = file.name.lastIndexOf(".");

const ext = dot >= 0
    ? file.name.slice(dot).toLowerCase()
    : "";

if (!extensions.includes(ext)) {
    error = "Unsupported file extension.";
}
else if (file.size > limit) {
    error = "File exceeds the size limit.";
}
else if (
    form.dataset.preview === "decrypt"
    && file.size < 53
) {
    error = "Encrypted file is too short.";
}