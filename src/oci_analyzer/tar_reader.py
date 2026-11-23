"""TAR parsing lives in oci_reader because descriptor and DiffID checks precede it."""

from .oci_reader import safe_tar_path

__all__ = ["safe_tar_path"]
