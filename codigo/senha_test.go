package main

import (
	"encoding/hex"
	"strings"
	"testing"
)

// vetor oficial RFC 7914/8018: PBKDF2-HMAC-SHA256("password","salt",1,32)
func TestPBKDF2VetorConhecido(t *testing.T) {
	dk := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	if got := hex.EncodeToString(dk); got != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b" {
		t.Fatalf("PBKDF2 divergente: %s", got)
	}
}

func TestSenhaForteIdaEVolta(t *testing.T) {
	salt := novoSalt()
	h := hashSenhaForte(salt, "senha-da-loja")
	if !strings.HasPrefix(h, prefixoPBKDF2) {
		t.Fatalf("formato inesperado: %s", h)
	}
	if !confereHashSenha(salt, "senha-da-loja", h) {
		t.Fatal("senha correta recusada")
	}
	if confereHashSenha(salt, "senha-errada", h) {
		t.Fatal("senha errada aceita")
	}
	if confereHashSenha(salt, "senha-da-loja", "pbkdf2$xx$sal$00") {
		t.Fatal("hash invalido aceito")
	}
}

// senha no formato antigo continua valida (ninguem fica trancado fora)
func TestSenhaAntigaContinuaValida(t *testing.T) {
	salt := novoSalt()
	legado := hashSenha(salt, "antiga123")
	if !confereHashSenha(salt, "antiga123", legado) {
		t.Fatal("hash legado recusado")
	}
	if confereHashSenha(salt, "outra", legado) {
		t.Fatal("hash legado aceitou senha errada")
	}
}
