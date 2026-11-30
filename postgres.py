import socket
import struct
import hashlib
import base64
import hmac
import secrets


class Postgres:
    def __init__(self, host, port, user, password, database):
        self.sock = socket.create_connection((host, port))

        try:
            payload = (
                struct.pack("!I", 196608)
                + f"user\0{user}\0".encode()
                + f"database\0{database}\0".encode()
                + b"client_encoding\0UTF8\0"
                + b"\0"
            )

            self.send(b"", payload)

            while True:
                kind, data = self.receive()

                if kind == b"R":
                    auth = struct.unpack_from("!I", data)[0]

                    if auth == 0:
                        continue

                    elif auth == 3:
                        self.send(
                            b"p", password.encode() + b"\0"
                        )

                    elif auth == 5:
                        salt = data[4:8]

                        digest = hashlib.md5(
                            (password + user).encode()
                        ).hexdigest().encode()

                        digest = hashlib.md5(
                            digest + salt
                        ).hexdigest()

                        self.send(
                            b"p",
                            f"md5{digest}\0".encode()
                        )
                    elif auth == 10:
                        self.scram_auth(password, data[4:])

                    else:
                        raise NotImplementedError(
                            f"Authentication type: {auth}"
                        )

                elif kind == b"E":
                    raise RuntimeError(data)

                elif kind == b"Z":
                    break

        except Exception:
            self.sock.close()
            raise

    def scram_auth(self, password, mechanisms):
        if b"SCRAM-SHA-256" not in mechanisms.split(b"\0"):
            raise RuntimeError("SCRAM-SHA-256 is not supported")

        # Генерируем случайное значение клиента
        nonce = secrets.token_hex(16)

        # Первое сообщение клиента
        client_first = f"n=,r={nonce}".encode()
        initial = b"n,," + client_first

        self.send(
            b"p",
            b"SCRAM-SHA-256\0"
            + struct.pack("!I", len(initial))
            + initial
        )

        # Получаем ответ сервера
        kind, data = self.receive()

        if kind != b"R" or data[:4] != struct.pack("!I", 11):
            raise RuntimeError(data)

        server_first = data[4:]

        params = dict(
            item.split("=", 1)
            for item in server_first.decode().split(",")
        )

        server_nonce = params["r"]
        salt = base64.b64decode(params["s"])
        iterations = int(params["i"])

        if not server_nonce.startswith(nonce) or server_nonce == nonce:
            raise RuntimeError("Invalid server nonce")

        # Вычисляем ключ на основе пароля
        salted_password = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt,
            iterations
        )

        client_key = hmac.digest(
            salted_password, b"Client Key", "sha256"
        )

        stored_key = hashlib.sha256(client_key).digest()

        client_final = f"c=biws,r={server_nonce}".encode()

        auth_message = b",".join([
            client_first,
            server_first,
            client_final
        ])

        client_signature = hmac.digest(
            stored_key, auth_message, "sha256"
        )

        # XOR двух последовательностей байтов
        proof = bytes(
            a ^ b
            for a, b in zip(client_key, client_signature)
        )

        # Отправляем доказательство знания пароля
        self.send(
            b"p",
            client_final + b",p=" + base64.b64encode(proof)
        )

        # Проверяем подлинность ответа сервера
        kind, data = self.receive()

        if kind != b"R" or data[:4] != struct.pack("!I", 12):
            raise RuntimeError(data)

        server_key = hmac.digest(
            salted_password, b"Server Key", "sha256"
        )

        server_signature = hmac.digest(
            server_key, auth_message, "sha256"
        )

        expected = b"v=" + base64.b64encode(server_signature)

        if not hmac.compare_digest(data[4:], expected):
            raise RuntimeError("Invalid server signature")

    def send(self, kind, payload):
        length = struct.pack("!I", len(payload) + 4)
        self.sock.sendall(kind + length + payload)

    def read(self, size):
        data = bytearray()

        while len(data) < size:
            chunk = self.sock.recv(size - len(data))

            if not chunk:
                raise ConnectionError("Connection closed")

            data.extend(chunk)

        return bytes(data)

    def receive(self):
        kind = self.read(1)
        length = struct.unpack("!I", self.read(4))[0]

        return kind, self.read(length - 4)

    def execute(self, sql):
        self.send(b"Q", sql.encode() + b"\0")

        columns = []
        rows = []
        error = None

        while True:
            kind, data = self.receive()

            if kind == b"T":
                count = struct.unpack_from("!H", data)[0]
                offset = 2
                columns = []
                rows = []

                for _ in range(count):
                    end = data.index(b"\0", offset)

                    columns.append(
                        data[offset:end].decode()
                    )

                    offset = end + 1 + 18

            elif kind == b"D":
                count = struct.unpack_from("!H", data)[0]
                offset = 2
                row = []

                for _ in range(count):
                    size = struct.unpack_from(
                        "!i", data, offset
                    )[0]

                    offset += 4

                    if size == -1:
                        row.append(None)
                    else:
                        row.append(
                            data[offset:offset + size].decode()
                        )
                        offset += size

                rows.append(row)

            elif kind == b"E":
                error = data

            elif kind == b"Z":
                if error is not None:
                    raise RuntimeError(error)

                return columns, rows

    def close(self):
        try:
            self.send(b"X", b"")
        finally:
            self.sock.close()