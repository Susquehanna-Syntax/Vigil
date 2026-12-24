from django.test import SimpleTestCase

from .validation import MAX_COMPOSE, StackError, validate_compose


S = "services:\n  a:\n    image: x\n"


class ValidateComposePinnedTests(SimpleTestCase):
    """Characterization pins for the compose validator's public behaviour."""

    def assert_error(self, text, expected):
        with self.assertRaises(StackError) as caught:
            validate_compose(text)
        self.assertEqual(str(caught.exception), expected)

    def test_error_table(self):
        cases = [
            ("empty", "", "the compose file is empty"),
            ("too large", "x" * (MAX_COMPOSE + 1), "the compose file is too large"),
            ("services required", "volumes: {}\n",
             "the compose file needs a services: mapping with at least one service"),
            ("top-level key", "something: else\n" + S,
             "top-level key 'something' is not allowed in a Vigil-managed stack"),
            ("variable key", S + "    ${K}: value\n",
             "compose file.services.a: variables are not allowed in keys (${K})"),
            ("podman extension", S + "x-podman:\n  in_pod: false\n",
             "compose file: x-podman is not allowed in a Vigil-managed stack"),
            ("service mapping", "services:\n  a: nope\n",
             "service 'a' must be a mapping"),
            ("service key", S + "    some_future_key: true\n",
             "service 'a': 'some_future_key' is not allowed in a Vigil-managed stack"),
            ("privileged variable", S + "    privileged: ${P}\n",
             "service 'a': privileged: variables are not allowed here (${P})"),
            ("privileged", S + "    privileged: true\n",
             "service 'a': privileged containers are not allowed"),
            ("namespace variable", S + "    pid: ${P}\n",
             "service 'a': pid: variables are not allowed here (${p})"),
            ("host namespace", S + "    pid: host\n",
             "service 'a': pid: host is not allowed"),
            ("network variable", S + "    network_mode: ${M}\n",
             "service 'a': network_mode: variables are not allowed here (${M})"),
            ("network outside stack", S + "    network_mode: service:missing\n",
             "service 'a': network_mode service:missing names a service outside this stack"),
            ("capability variable", S + "    cap_add: ['${CAP}']\n",
             "service 'a': cap_add: variables are not allowed here (${CAP})"),
            ("capability", S + "    cap_add: [ALL]\n",
             "service 'a': cap_add: ALL is not allowed"),
            ("security option variable", S + "    security_opt: ['${OPT}']\n",
             "service 'a': security_opt: variables are not allowed here (${OPT})"),
            ("security option", S + "    security_opt: ['apparmor:unconfined']\n",
             "service 'a': security_opt apparmor:unconfined is not allowed"),
            ("device variable", S + "    devices: ['${DEV}:/dev/x']\n",
             "service 'a': devices: variables are not allowed here (${DEV})"),
            ("device", S + "    devices: ['/dev/sda:/dev/sda']\n",
             "service 'a': passing through the host device /dev/sda is not allowed"),
            ("mapping sysctl", S + "    sysctls: {kernel.core_pattern: 'x'}\n",
             "service 'a': sysctl kernel.core_pattern is not allowed (only net.*)"),
            ("list sysctl", S + "    sysctls: [kernel.core_pattern]\n",
             "service 'a': sysctl kernel.core_pattern is not allowed (only net.*)"),
            ("volumes_from variable", S + "    volumes_from: ['${V}']\n",
             "service 'a': volumes_from: variables are not allowed here (${V})"),
            ("volumes_from outside stack", S + "    volumes_from: ['container:portainer']\n",
             "service 'a': volumes_from may only name a service in this stack (container:portainer)"),
            ("env_file variable", S + "    env_file: ${F}\n",
             "service 'a': env_file: variables are not allowed here (${F})"),
            ("env_file path", S + "    env_file: /etc/shadow\n",
             "service 'a': env_file must be a path inside the stack's folder, not /etc/shadow"),
            ("build key", "services:\n  a:\n    build: {context: ., ssh: [default]}\n",
             "service 'a': build.ssh is not allowed in a Vigil-managed stack"),
            ("build context variable", "services:\n  a:\n    build: {context: '${C}'}\n",
             "service 'a': build.context: variables are not allowed here (${C})"),
            ("build dockerfile variable", "services:\n  a:\n    build: {dockerfile: '${D}'}\n",
             "service 'a': build.dockerfile: variables are not allowed here (${D})"),
            ("build path", "services:\n  a:\n    build: /\n",
             "service 'a': build.context must be a path inside the stack's folder, not /"),
            ("build network", "services:\n  a:\n    build: {context: ., network: host}\n",
             "service 'a': build.network host is not allowed"),
            ("cache variable", "services:\n  a:\n    build: {context: ., cache_from: ['${C}']}\n",
             "service 'a': build.cache_from: variables are not allowed here (${C})"),
            ("local cache", "services:\n  a:\n    build: {context: ., cache_from: ['type=local,src=/etc']}\n",
             "service 'a': build.cache_from may not read a local path (type=local,src=/etc)"),
            ("context variable", "services:\n  a:\n    build: {context: ., additional_contexts: {h: '${C}'}}\n",
             "service 'a': build.additional_contexts: variables are not allowed here (${C})"),
            ("context path", "services:\n  a:\n    build: {context: ., additional_contexts: {h: /etc}}\n",
             "service 'a': build.additional_contexts must be a path inside the stack's folder, not /etc"),
            ("volume variable", S + "    volumes: ['${HOSTDIR}:/data']\n",
             "service 'a': volumes: variables are not allowed here (${HOSTDIR})"),
            ("long volume variable", S + "    volumes:\n      - {type: bind, source: '${D}', target: /d}\n",
             "service 'a': volumes: variables are not allowed here (${D})"),
            ("home bind", S + "    volumes: ['~/.ssh:/keys']\n",
             "service 'a': binding a home directory (~/.ssh) is not allowed"),
            ("bind climb", S + "    volumes: ['../../etc:/x']\n",
             "service 'a': a bind source may not climb out with '..' (../../etc)"),
            ("forbidden bind", S + "    volumes: ['/etc:/host-etc:ro']\n",
             "service 'a': binding /etc from the host is not allowed"),
            ("driver variable", S + "    volumes: ['d:/d']\nvolumes:\n  d:\n    driver_opts: {o: bind, device: '${X}'}\n",
             "volume 'd': driver_opts: variables are not allowed here (${X})"),
            ("driver path", S + "    volumes: ['d:/d']\nvolumes:\n  d:\n    driver_opts: {type: none, o: bind, device: /etc}\n",
             "volume 'd': binding the host path /etc is not allowed"),
            ("secret variable", S + "secrets:\n  s:\n    file: '${F}'\n",
             "secret 's': variables are not allowed here (${F})"),
            ("secret path", S + "secrets:\n  s:\n    file: /etc/shadow\n",
             "secret 's': file must be a path inside the stack's folder, not /etc/shadow"),
            ("config path", S + "configs:\n  c:\n    file: /root/.ssh/id_rsa\n",
             "config 'c': file must be a path inside the stack's folder, not /root/.ssh/id_rsa"),
            ("deep nesting", "services:\n  a:\n    image: x\nx-deep: " + "[" * 70 + "0" + "]" * 70 + "\n",
             "compose file.x-deep: nested too deeply"),
        ]
        for label, text, expected in cases:
            with self.subTest(label=label):
                self.assert_error(text, expected)

    def test_yaml_error_is_pinned(self):
        self.assert_error(
            "services: [",
            "the compose file is not valid YAML: while parsing a flow node\n"
            "expected the node content, but found '<stream end>'\n"
            "  in \"<unicode string>\", line 1, column 12:\n"
            "    services: [\n"
            "               ^",
        )

    def test_first_error_wins(self):
        cases = [
            ("top-level before service", "something: else\n" + S + "    privileged: true\n",
             "top-level key 'something' is not allowed in a Vigil-managed stack"),
            ("service key before privileged", S + "    some_future_key: true\n    privileged: true\n",
             "service 'a': 'some_future_key' is not allowed in a Vigil-managed stack"),
            ("privileged before namespace", S + "    privileged: true\n    pid: host\n",
             "service 'a': privileged containers are not allowed"),
            ("network before capability", S + "    network_mode: service:missing\n    cap_add: [ALL]\n",
             "service 'a': network_mode service:missing names a service outside this stack"),
            ("capability before security option", S + "    cap_add: [ALL]\n    security_opt: ['apparmor:unconfined']\n",
             "service 'a': cap_add: ALL is not allowed"),
            ("volumes_from before env_file", S + "    volumes_from: ['container:x']\n    env_file: /etc/x\n",
             "service 'a': volumes_from may only name a service in this stack (container:x)"),
            ("env_file before build", S + "    env_file: /etc/x\n    build: /\n",
             "service 'a': env_file must be a path inside the stack's folder, not /etc/x"),
            ("build before volume", "services:\n  a:\n    build: /\n    volumes: ['/etc:/x']\n",
             "service 'a': build.context must be a path inside the stack's folder, not /"),
        ]
        for label, text, expected in cases:
            with self.subTest(label=label):
                self.assert_error(text, expected)

    def test_valid_document_is_returned(self):
        text = S + "    environment: {TZ: '${TZ:-UTC}'}\n"
        self.assertEqual(validate_compose(text), {
            "services": {"a": {"image": "x", "environment": {"TZ": "${TZ:-UTC}"}}},
        })
