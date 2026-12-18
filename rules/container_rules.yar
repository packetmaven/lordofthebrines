// LordofTheBrines YARA rules for non-pickle containers and loader stages.
//
// These rules complement the Python-side triage (npy_triage.py,
// py_source_analyzer.py) so IR and hunting teams can sweep corpora with
// plain YARA. They target the "fake tensors" campaign class documented
// by Knostic (Dec 2026): XOR-wrapped native builds stored as NumPy
// files and Python controllers built for notebook compute platforms.
//
// Reference: https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle

rule NPY_XOR_Wrapped_ELF
{
    meta:
        description = "NumPy .npy file whose payload decodes to an ELF header under a single-byte XOR key"
        author = "LordofTheBrines"
        reference = "https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle"
        confidence = "high"
    strings:
        // XOR modifier applies to text strings only; \x7fELF is the 4-byte ELF magic.
        $elf = "\x7fELF" xor(0x01-0xFF)
    condition:
        uint32(0) == 0x4D554E93 and $elf
}

rule NPY_XOR_Wrapped_MachO
{
    meta:
        description = "NumPy .npy file whose payload decodes to a Mach-O header under a single-byte XOR key"
        author = "LordofTheBrines"
        reference = "https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle"
        confidence = "high"
    strings:
        // Magic values for 32/64-bit LE, 64-bit BE, and the fat-binary form
        // (which also matches Java class files under key 0; see the
        // Python-side cputype/filetype validation in npy_triage.py).
        $m64le = "\xfe\xed\xfa\xcf" xor(0x01-0xFF)
        $m32le = "\xfe\xed\xfa\xce" xor(0x01-0xFF)
        $m64be = "\xcf\xfa\xed\xfe" xor(0x01-0xFF)
        $m32be = "\xce\xfa\xed\xfe" xor(0x01-0xFF)
        $fat = "\xca\xfe\xba\xbe" xor(0x01-0xFF)
    condition:
        uint32(0) == 0x4D554E93 and any of them
}

rule NPY_Plaintext_ELF_Payload
{
    meta:
        description = "NumPy .npy file whose payload contains a plaintext ELF header"
        author = "LordofTheBrines"
        confidence = "high"
    strings:
        $elf = { 7F 45 4C 46 (01|02) (01|02) }
    condition:
        uint32(0) == 0x4D554E93 and $elf
}

rule PY_Exec_Into_Namespace_Loader
{
    meta:
        description = "Python source that exec()s content into a caller-supplied namespace (loader stub)"
        author = "LordofTheBrines"
        reference = "https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle"
        confidence = "medium"
    strings:
        $exec = "exec(" ascii
        $sibling = ".with_name(" ascii
        $read = ".read_text(" ascii
        $file = "__file__" ascii
    condition:
        $exec and 2 of ($sibling, $read, $file)
}

rule PY_Kaggle_Miner_Controller
{
    meta:
        description = "Python source combining Kaggle notebook targeting with native-load or HF Spaces control patterns"
        author = "LordofTheBrines"
        reference = "https://www.knostic.ai/blog/fake-tensors-hugging-face-gpu-miner-kaggle"
        confidence = "high"
    strings:
        $k1 = "KAGGLE_KERNEL_NAME" ascii
        $k2 = "KAGGLE_KEY" ascii
        $k3 = "/kaggle/working" ascii
        $s1 = ".hf.space" ascii
        $ua = "huggingface_hub/" ascii
        $cdll = "ctypes.CDLL" ascii
        $elf = "127, 69, 76, 70" ascii
        $chr = " for c in " ascii
    condition:
        (2 of ($k1, $k2, $k3) and 2 of ($s1, $ua, $cdll, $elf)) or
        (1 of ($k1, $k2, $k3) and 3 of ($s1, $ua, $cdll, $elf, $chr))
}
