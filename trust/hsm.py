"""KMS/HSM client for the sealed key store (envelope encryption over PKCS#11).
A 256-bit AES key-encryption key (KEK) lives on a PKCS#11 token, created non-extractable and sensitive, so it never leaves the token.
sealing: a random data key encrypts the secret (AES-256-GCM, the label as associated data); the token wraps the data key (AES key wrap).
Only the wrapped data key is stored. A real HSM or a KMS that offers PKCS#11 replaces the module path: nothing else changes.
Configuration comes from the environment: GHOST_TRUST_HSM_MODULE (path of the PKCS#11 library), GHOST_TRUST_HSM_TOKEN (token label),
GHOST_TRUST_HSM_PIN_FILE (a file holding the user PIN, mode 600; the PIN itself is never taken from a variable), GHOST_TRUST_HSM_KEY (key label, default ghost-kek)."""
import os

from trust.keystore import SealError


class HsmError(SealError):
    pass


def _pkcs11():
    try:
        import pkcs11
    except ImportError as e:
        raise HsmError("python-pkcs11 is not installed: %s" % e)
    return pkcs11


class Hsm:
    def __init__(self, module, token_label, pin, key_label="ghost-kek"):
        self.module, self.token_label, self._pin, self.key_label = module, token_label, pin, key_label

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        module, token, pin_file = env.get("GHOST_TRUST_HSM_MODULE"), env.get("GHOST_TRUST_HSM_TOKEN"), env.get("GHOST_TRUST_HSM_PIN_FILE")
        if not (module and token and pin_file):
            raise HsmError("set GHOST_TRUST_HSM_MODULE, GHOST_TRUST_HSM_TOKEN and GHOST_TRUST_HSM_PIN_FILE")
        try:
            if os.stat(pin_file).st_mode & 0o077:
                raise HsmError("the PIN file must not be readable by group or others (chmod 600)")
            with open(pin_file) as f:
                pin = f.read().strip()
        except OSError as e:
            raise HsmError("cannot read the PIN file: %s" % type(e).__name__)
        return cls(module, token, pin, env.get("GHOST_TRUST_HSM_KEY", "ghost-kek"))

    def _session(self):
        p = _pkcs11()
        try:
            return p.lib(self.module).get_token(token_label=self.token_label).open(user_pin=self._pin, rw=True)
        except Exception as e:
            raise HsmError("cannot open the HSM token: %s" % type(e).__name__)

    def _kek(self, s):
        from pkcs11 import Attribute, ObjectClass
        found = list(s.get_objects({Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.LABEL: self.key_label}))
        if len(found) != 1:
            raise HsmError("expected exactly one key labelled %r on the token, found %d" % (self.key_label, len(found)))
        return found[0]

    def create_kek(self):
        from pkcs11 import Attribute, KeyType, ObjectClass
        with self._session() as s:
            if list(s.get_objects({Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.LABEL: self.key_label})):
                raise HsmError("a key labelled %r already exists on the token" % self.key_label)
            s.generate_key(KeyType.AES, 256, label=self.key_label, store=True,
                           template={Attribute.EXTRACTABLE: False, Attribute.SENSITIVE: True})

    def wrap_dek(self, dek):
        from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass
        with self._session() as s:
            kek = self._kek(s)
            tmp = s.create_object({Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.KEY_TYPE: KeyType.AES, Attribute.VALUE: dek,
                                   Attribute.TOKEN: False, Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: False})
            try:
                return bytes(kek.wrap_key(tmp, mechanism=Mechanism.AES_KEY_WRAP))
            except Exception as e:
                raise HsmError("the token could not wrap the data key: %s" % type(e).__name__)
            finally:
                tmp.destroy()

    def unwrap_dek(self, wrapped):
        from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass
        with self._session() as s:
            kek = self._kek(s)
            try:
                k = kek.unwrap_key(ObjectClass.SECRET_KEY, KeyType.AES, wrapped, mechanism=Mechanism.AES_KEY_WRAP,
                                   template={Attribute.EXTRACTABLE: True, Attribute.SENSITIVE: False, Attribute.TOKEN: False})
            except Exception:
                raise HsmError("the token refused to unwrap the data key (wrong key, or a tampered file)")
            try:
                return bytes(k[Attribute.VALUE])
            finally:
                k.destroy()
