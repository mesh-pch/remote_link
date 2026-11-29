SDP = ("v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
       "a=fingerprint:sha-256 " + ":".join(["AB"] * 32) + "\r\n"
       "a=candidate:unit 1 udp 1234 172.20.0.12 45678 typ host\r\n")
