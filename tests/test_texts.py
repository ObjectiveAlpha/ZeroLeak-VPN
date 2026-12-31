"""Everything the app says exists in every language, and the dictionaries hold nothing else."""

import json
import re
import shutil
import subprocess
import unittest

import tests  # noqa: F401  (redirects all data paths)
from tests.texts import HOLE, SCRIPTS, in_python, in_scripts
from zeroleak.services.settings import SettingsStore
from zeroleak.texts import LANGUAGES, dictionary, native

TRANSLATIONS = LANGUAGES[1:]

# These files hold the texts of all languages, or no texts for people at all.
_OWN_TEXTS = (
    *(f"{language}.js" for language in TRANSLATIONS), *(f"learn-{language}.js" for language in LANGUAGES),
    "help.js", "diagrams.js", "demo.js", "i18n.js", "fonts.js",
)  # fmt: skip
_NO_TEXTS = ("tables.py", "wfp.py", "dns_servers.py")

# Commands, addresses, names in the registry, drawings
_TECHNICAL = re.compile(
    r"Step '|(?:SELECT|INSERT|UPDATE|DELETE|CREATE) |(?:Get|Set|ConvertTo)-|(?:GET|HEAD) |HTTP|Mozilla/|M[\d.]+ [\d.]+|.*(?:\\|Standard Time).*",
    re.DOTALL,
)
# The log, names of filters and brands, and the start of messages that go on
_ALLOWED = {
    "English", "Escape", "Enter", "GlobalAlloc failed", "The answer is not HTTP", "System-wide V2Ray and SOCKS5 VPN for Windows", "ZeroLeak VPN",
    "QUIC + TLS", "TCP + TLS", "OpenVPN", "SOCKS5", "IKEv2", "SSH", "Tailscale", "AnyTLS", "Snell", "PRIVATE KEY", "ZeroLeak IKEv2", "ZeroLeak IKEv2 test",
    "Cisco AnyConnect", "GlobalProtect", "Fortinet", "Pulse Secure", "Network Connect", "United Kingdom", "Türkiye", "KB", "MB", "GB", "TB", "KB/s", "MB/s", "Epic Games", "Google Play", "X (Twitter)", "Bundle Import",
    "DHCP request", "DHCP answer", "DHCPv6 request", "DHCPv6 answer", "DNS outside the tunnel", "Local name search", "WebRTC address search",
    "Local proxy program", "Server check of this app", "Server lookup of this app", "Everything else", "Home network", f"IPv6 neighbor discovery {HOLE}",
    f"The {HOLE} in this WireGuard config is missing or damaged.",
    "DNS of", "DNS query", "DNS answer", "Windows did not accept the autostart task:", "The core rejected this server's configuration:",
    "Output closed, exit code %s", f"Unknown command {HOLE}", f"Unhandled rejection: {HOLE}", f"Event {HOLE} on page {HOLE}: {HOLE}", f"Start-up: {HOLE}",
}
_COUNTRIES = {  # other spellings and shorter names than those of the browser
    "The Netherlands", "Turkey", "United States", "Korea", "Hong Kong", "Hong Kong SAR", "Macao SAR", "Myanmar", "Palestinian Authority", "Congo (DRC)", "Congo",
    "Cabo Verde", "Bonaire, Sint Eustatius and Saba", "St Helena, Ascension, Tristan da Cunha", "Azerbaijan", "United Arab Emirates", "Saudi Arabia",
}
_ENGLISH = re.compile(r"[A-Za-z]{2,}(?: [a-z]{2,}){2,}")


def _is_for_people(text: str) -> bool:
    letters = text.replace(HOLE, "")
    return (
        len(re.findall(r"[A-Za-z]{2,}", letters)) > (1 if HOLE in text else 0)
        and re.match(rf"[A-Z{HOLE}]", text) is not None
        and text not in _ALLOWED
        and not _TECHNICAL.match(text)
    )


def _sources() -> list[tuple[str, str]]:
    found = [(f"{file}:{line}", text.strip()) for file, line, text in in_python() if not file.endswith(_NO_TEXTS) and " " in text.strip()]
    return found + [(f"{file}:{line}", text.strip()) for file, line, text in in_scripts(*_OWN_TEXTS)]


def _run_in_node(files: list[str], program: str, data: object) -> object:
    """The result of a script that uses files of the page."""
    program = (
        "const fs = require('fs'); globalThis.window = globalThis; globalThis.ZL = {}; globalThis.document = { documentElement: {} };"
        "const [folder, files, data] = JSON.parse(fs.readFileSync(0, 'utf8'));"
        "for (const name of files) (0, eval)(fs.readFileSync(`${folder}/${name}`, 'utf8'));"
        f"console.log(JSON.stringify({program}));"
    )
    job = subprocess.run(["node", "-e", program], input=json.dumps([str(SCRIPTS), files, data]), capture_output=True, text=True, encoding="utf-8", check=True)
    return json.loads(job.stdout)


class TranslationTest(unittest.TestCase):
    def test_the_app_starts_in_english(self):
        self.assertEqual(SettingsStore().values.language, "en")

    def test_every_text_is_translated(self):
        for place, text in _sources():
            if _is_for_people(text):
                for language in TRANSLATIONS:
                    with self.subTest(language, place=place, text=text):
                        translated = dictionary(language).translate(text)
                        self.assertIsNotNone(translated)
                        self.assertNotRegex(translated, _ENGLISH)

    def test_every_step_of_a_script_has_a_name(self):
        """Its name stands before the error message of Windows, as in "Time zone: Access is denied"."""
        names = {name for *_, text in in_python() for name in re.findall(r"""\bStep ['"]([^'"$]+)['"]""", text)}
        self.assertGreater(len(names), 10)
        for name in (*names, "Firewall profile Domain", "DNS of Wi-Fi", "Pin DNS of Wi-Fi"):
            for language in TRANSLATIONS:
                with self.subTest(language, name=name):
                    self.assertIsNotNone(dictionary(language).translate(name))

    def test_no_translation_is_left_over(self):
        texts = "\n".join({text for *_, text in in_python()} | {text for *_, text in in_scripts(*_OWN_TEXTS)})
        patterns = [re.compile(".*?".join(map(re.escape, text.split(HOLE)))) for text in texts.split("\n") if HOLE in text and len(text) > 12]
        for key in {key for language in TRANSLATIONS for key in dictionary(language).entries}:
            pieces = [piece.strip(" ?.:,()") for piece in re.split(r"\{\w+\}|\n", key)]
            known = key in _COUNTRIES or all(piece in texts for piece in pieces) or any(pattern.fullmatch(key) for pattern in patterns)
            with self.subTest(key=key):
                self.assertTrue(known)

    def test_placeholders_and_letters(self):
        wrong = {"fa": "[كي٠-٩]", "ru": "[A-Za-z][а-яё]|[а-яё][A-Za-z]"}  # letters that look alike, but searching does not find them
        for language in TRANSLATIONS:
            for key, value in dictionary(language).entries.items():
                with self.subTest(language, key=key):
                    self.assertEqual(sorted(re.findall(r"\{\w+\}", key)), sorted(re.findall(r"\{\w+\}", value)))
                    self.assertNotRegex(value, wrong[language])

    def test_texts_inside_texts(self):
        self.assertEqual(native("fa", "Time zone: Unknown; Location sensor"), "منطقه زمانی: نامشخص؛ مکان‌یاب")
        self.assertEqual(native("ru", "Time zone: Unknown; Location sensor"), "Часовой пояс: Неизвестно; Датчик геолокации")
        for language in LANGUAGES:
            self.assertEqual(native(language, "Something new"), "Something new")
        self.assertEqual(native("en", "Go back to version {version}", version="1.0.0"), "Go back to version 1.0.0")
        self.assertEqual(native("ru", "Go back to version {version}", version="1.0.0"), "Вернуться к версии 1.0.0")

    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed")
    def test_the_page_and_the_boxes_of_windows_say_the_same(self):
        for language in TRANSLATIONS:
            texts = sorted({text for *_, text in in_python() if HOLE not in text and dictionary(language).translate(text)})
            program = "(ZLi18n.setLanguage(data[0]), data[1].map((text) => ZLi18n.translate(text).replace(/[\\u2066\\u2069]/g, '')))"
            page = _run_in_node(["i18n.js", f"{language}.js"], program, [language, texts])
            for text, translated in zip(texts, page, strict=True):
                with self.subTest(language, text=text):
                    self.assertEqual(dictionary(language).translate(text), translated.strip())

    @unittest.skipUnless(shutil.which("node"), "Node.js is not installed")
    def test_tutorial_and_help_are_complete_in_every_language(self):
        help_texts, tutorial = _run_in_node(["help.js", *(f"learn-{language}.js" for language in LANGUAGES)], "[ZL.HELP, ZL.LEARN]", None)
        for topic, texts in help_texts.items():
            for language in LANGUAGES:
                with self.subTest(language, topic=topic):
                    self.assertTrue(all(texts[language].get(part) for part in ("title", "what", "when", "example", "tip")))
        for language in LANGUAGES:
            with self.subTest(language):
                own, first = tutorial[language], tutorial[LANGUAGES[0]]
                self.assertEqual([chapter["id"] for chapter in own["guide"] + own["how"]], [chapter["id"] for chapter in first["guide"] + first["how"]])
                self.assertEqual([len(group["items"]) for group in own["faq"]], [len(group["items"]) for group in first["faq"]])

    def test_every_drawing_has_a_text_for_every_language(self):
        source = (SCRIPTS / "diagrams.js").read_text(encoding="utf-8")
        text = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
        self.assertEqual(len(re.findall(rf"\bt\({text}, {text}, {text}\)", source)), len(re.findall(r"\bt\([\"']", source)))


if __name__ == "__main__":
    unittest.main()
