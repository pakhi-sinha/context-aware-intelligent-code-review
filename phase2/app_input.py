"""Input validation for the Streamlit code-review boundary."""

from __future__ import annotations


MAX_SOURCE_BYTES = 5 * 1024 * 1024


class SourceInputError(ValueError):
    """A concise, safe-to-display source-input validation error."""


def detect_language(uploaded_name: str | None = None, selected_language: str | None = None) -> str:
    """Resolve language by file extension, or by explicit selection for pasted code.

    Pasted source is not guessed from syntax because short snippets are ambiguous.
    """
    if selected_language is not None and selected_language not in {"Python", "Java"}:
        raise SourceInputError("Choose a supported language: Python or Java.")
    if uploaded_name is not None:
        if not isinstance(uploaded_name, str):
            raise SourceInputError("The uploaded filename is invalid.")
        suffix = uploaded_name.casefold().rsplit(".", 1)[-1] if "." in uploaded_name else ""
        inferred = {"py": "Python", "java": "Java"}.get(suffix)
        if inferred is None:
            raise SourceInputError("Only .py and .java source files are supported.")
        if selected_language is not None and selected_language != inferred:
            raise SourceInputError(f"The selected language is {selected_language}, but the uploaded file is {inferred}.")
        return inferred
    return selected_language or "Python"


def prepare_source(
    pasted_code: str,
    *,
    uploaded_name: str | None = None,
    uploaded_bytes: bytes | None = None,
    language: str | None = None,
) -> tuple[str, str]:
    """Validate pasted or uploaded source text and return text plus source name."""
    language = detect_language(uploaded_name, language)
    extension = ".py" if language == "Python" else ".java"
    language_name = language
    if uploaded_name is not None:
        if not isinstance(uploaded_name, str) or not uploaded_name.casefold().endswith(extension):
            raise SourceInputError(f"Only {extension} files are supported for {language_name} upload.")
        if not isinstance(uploaded_bytes, bytes):
            raise SourceInputError("The uploaded file could not be read. Please try again.")
        if len(uploaded_bytes) > MAX_SOURCE_BYTES:
            raise SourceInputError(f"The {language_name} file is too large. Maximum upload size is 5 MiB.")
        try:
            code = uploaded_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SourceInputError(f"Uploaded {language_name} file must use UTF-8 text encoding.") from exc
        source_name = uploaded_name
    else:
        if not isinstance(pasted_code, str):
            raise SourceInputError("Paste Python source code or upload a .py file.")
        code = pasted_code
        source_name = f"pasted_code{extension}"
        if len(code.encode("utf-8")) > MAX_SOURCE_BYTES:
            raise SourceInputError(f"The pasted source is too large. Maximum source size is 5 MiB.")

    if not code.strip():
        raise SourceInputError(f"Enter non-empty {language_name} code or upload a non-empty {extension} file.")
    return code, source_name
