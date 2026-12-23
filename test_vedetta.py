"""Prove senza rete: python3 -m unittest"""
import copy
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import vedetta as v


def host(ip, mac, porte=(), **altro):
    return {"ip": ip, "mac": mac, "marca": "", "nome": "", "scaduto": False, "questo_pc": False, "annunci": [],
            "mac_casuale": False, "porte": {f"{p}/tcp": {"servizio": s, "prodotto": d} for p, s, d in porte}, **altro}


FTP = (21, "ftp", "vsftpd 3.0.5")


class Confronto(unittest.TestCase):
    def setUp(self):
        self.archivio = {}
        self.nas = host("192.0.2.20", "00:00:5e:00:53:20", [FTP])
        v.componi([copy.deepcopy(self.nas)], self.archivio, "2026-01-01T00:00:00")

    def foto(self, *altri, **argomenti):
        return v.componi([copy.deepcopy(h) for h in altri], self.archivio, "2026-01-02T00:00:00", **argomenti)

    def test_telefono_di_passaggio_ha_gravita_bassa(self):
        f = self.foto(self.nas, host("192.0.2.9", "5a:00:00:00:00:09", mac_casuale=True))
        self.assertEqual([(c["tipo"], c["gravita"]) for c in f["cambiamenti"]], [("nuovo_dispositivo", "bassa")])

    def test_sconosciuto_con_porte_aperte_resta_media(self):
        f = self.foto(self.nas, host("192.0.2.9", "5a:00:00:00:00:09", [(80, "http", "")], mac_casuale=True))
        self.assertEqual(f["cambiamenti"][0]["gravita"], "media")

    def test_telefono_che_non_risponde(self):
        f = self.foto(self.nas, host("192.0.2.9", "5a:00:00:00:00:09", mac_casuale=True, scaduto=True))
        self.assertEqual(f["cambiamenti"][0]["gravita"], "bassa")
        self.assertIn("Non ha risposto in tempo", f["cambiamenti"][0]["testo"])
        d = v.Dati(f, [], None, 12)
        self.assertIn("porte non verificate", d.sommario())
        self.assertTrue(d.dettaglio_dispositivo("192.0.2.9")["porte_verificate"].startswith("no"))

    def test_si_accetta_anche_una_porta_senza_avviso(self):
        ssh = host("192.0.2.20", "00:00:5e:00:53:20", [(82, "ssh", "OpenSSH 10.2p1")])
        self.foto(ssh)
        self.archivio["00:00:5e:00:53:20"]["accettati"] = {"82/tcp": {"motivo": "voluto", "servizio": "ssh", "prodotto": "OpenSSH 10.2p1"}}
        f = self.foto(ssh)
        self.assertEqual(f["accettate"], [{"ip": "192.0.2.20", "porta": "82/tcp", "motivo": "voluto"}])
        self.assertEqual(v.Dati(f, [], None, 12).controllabili(), [])

    def accetta(self):
        self.archivio["00:00:5e:00:53:20"]["accettati"] = {
            "21/tcp": {"motivo": "voluto", "servizio": "ftp", "prodotto": "vsftpd 3.0.5"}}

    def test_porta_accettata(self):
        self.accetta()
        f = self.foto(self.nas)
        self.assertEqual(f["avvisi"][0]["accettato"], "voluto")
        d = v.Dati(f, [], None, 12)
        self.assertEqual(d.controllabili(), [])
        self.assertIn('["192.0.2.20", "21/tcp", "voluto"]', d.sommario())

    def test_accettazione_resta_se_cambia_solo_la_versione(self):
        self.accetta()
        self.assertTrue(self.foto(host("192.0.2.20", "00:00:5e:00:53:20", [(21, "ftp", "vsftpd 3.1.0")]))["avvisi"][0]["accettato"])
        self.assertTrue(self.foto(host("192.0.2.20", "00:00:5e:00:53:20", [(21, "", "")]))["avvisi"][0]["accettato"])

    def test_accettazione_decade_se_cambia_il_servizio(self):
        self.accetta()
        f = self.foto(host("192.0.2.20", "00:00:5e:00:53:20", [(21, "ftp", "ProFTPD 1.3.8")]))
        self.assertIsNone(f["avvisi"][0]["accettato"])
        self.assertIn("accettazione_decaduta", [c["tipo"] for c in f["cambiamenti"]])

    def test_nuovo_varco(self):
        prima = self.foto(self.nas, varchi={"stato": "attivo", "voci": []})
        varco = {"porta": "varco:2121/tcp", "ip": "192.0.2.20", "interna": 21, "descrizione": ""}
        f = self.foto(self.nas, varchi={"stato": "attivo", "voci": [varco]}, precedente=prima)
        self.assertEqual(f["cambiamenti"][0]["tipo"], "nuovo_varco")
        self.assertEqual(f["avvisi"][0]["gravita"], "alta")

    def test_escluso_per_mac_o_ip(self):
        conf = {"rete": {"escludi": {"00:00:5e:00:53:20", "192.0.2.7"}}}
        self.assertTrue(v.escluso(self.nas, conf))
        self.assertTrue(v.escluso(host("192.0.2.7", ""), conf))
        self.assertFalse(v.escluso(host("192.0.2.8", ""), conf))


class QuandoServeIlModello(unittest.TestCase):
    """Cinque giorni di scansioni: il modello deve lavorare solo quando c'è una novità."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dati, self.report = Path(t.name, "dati"), Path(t.name, "report")
        self.archivio, self.giorno, self.chiamate = {}, 0, []
        self.nas = host("192.0.2.20", "00:00:5e:00:53:20", [(445, "microsoft-ds", "Samba")])
        self.fatti, self.funziona = [], True

    def analizza(self, conf, d, scelto=None):
        self.chiamate.append(d.sommario())
        return {"modello": "prova", "riepilogo": "ok", "problemi": [], "scartati": 0, "traccia": [], "minuti": 1,
                "falliti": []} if self.funziona else {"modello": None, "falliti": ["RAM occupata"]}

    def scansione(self, *host_accesi, quando="novita"):
        self.giorno += 1
        foto = v.componi([copy.deepcopy(h) for h in host_accesi], self.archivio, f"2026-01-0{self.giorno}T13:00:00")
        v.scrivi_json(self.dati / "scansioni" / f"2026-01-0{self.giorno}.json", foto)
        v.scrivi_json(self.dati / "archivio.json", self.archivio)
        esito = {"script": ["x"], "uscite": {"x": "y"}, "fatti": [{"gravita": "alta", "fatto": f} for f in self.fatti]}
        prima = len(self.chiamate)
        with mock.patch.object(v, "analizza", self.analizza), mock.patch.object(v, "rete_bloccata", lambda _: True), \
                mock.patch.object(v, "chiedi_controllo", lambda *_: copy.deepcopy(esito)), mock.patch("builtins.print"):
            v.comando_report({"agente": {"quando": quando}}, self.dati, self.report, types.SimpleNamespace(senza_ai=False, modello=None))
        return len(self.chiamate) > prima, (self.report / "ultimo.md").read_text()

    def test_solo_con_novita(self):
        self.assertTrue(self.scansione(self.nas)[0])
        chiamato, testo = self.scansione(self.nas)
        self.assertIn("ultimo-risposte.md", testo)
        self.assertIn("`x`", (self.report / "ultimo-risposte.md").read_text())
        self.assertNotIn("`x`", testo)
        self.assertFalse(chiamato)
        self.assertIn("Non serviva", testo)
        self.assertIn("2026-01-01.md", testo)
        self.assertTrue(self.scansione(self.nas, host("192.0.2.9", "00:00:5e:00:53:09"))[0])
        self.assertFalse(self.scansione(self.nas)[0])
        self.assertTrue(self.scansione(self.nas, quando="sempre")[0])

    def test_rifare_il_report_non_cancella_l_analisi(self):
        self.scansione(self.nas)
        prima = (self.report / "2026-01-01.md").read_text()
        with mock.patch.object(v, "analizza", self.analizza), mock.patch("builtins.print"):
            v.comando_report({"agente": {}}, self.dati, self.report, types.SimpleNamespace(senza_ai=False, modello=None))
        self.assertEqual(len(self.chiamate), 1)
        self.assertEqual((self.report / "2026-01-01.md").read_text(), prima)

    def test_un_fatto_nuovo_e_una_novita(self):
        self.scansione(self.nas)
        self.fatti = ["accetta SMBv1"]
        self.assertTrue(self.scansione(self.nas)[0])
        self.assertIn('["192.0.2.20", 445, ["accetta SMBv1"]]', self.chiamate[-1])
        self.assertFalse(self.scansione(self.nas)[0])

    def test_novita_in_sospeso_se_il_modello_non_parte(self):
        self.scansione(self.nas)
        self.funziona = False
        testo = self.scansione(self.nas, host("192.0.2.9", "00:00:5e:00:53:09"))[1]
        self.assertIn("restano in sospeso", testo)
        self.funziona = True
        self.assertTrue(self.scansione(self.nas)[0])
        self.assertIn("GIORNI SCORSI", self.chiamate[-1])
        self.assertFalse(self.scansione(self.nas)[0])


class TestoNonFidato(unittest.TestCase):
    def test_annunci(self):
        riga = '=;wlan0;IPv4;Mac\\032di\\032casa;_airplay._tcp;local;mac.local;192.0.2.59;7000;"model=Mac16,1" "x=<img src=x>"'
        self.assertEqual(v.leggi_annunci(riga + "\n+;wlan0;IPv4;altro;_ssh._tcp;local"),
                         {"192.0.2.59": {"nome": "Mac di casa", "tipi": ["AirPlay"], "modello": "Mac16,1"}})

    def test_varchi(self):
        testo = "Found valid IGD : http://x\n i protocol exPort->inAddr:inPort description remoteHost leaseTime\n" \
                " 0 TCP  8080->192.0.2.40:80    'cam <b>' '' 0\n 1 UDP 41641->192.0.2.20:41641 'vpn' '' 3600\n"
        f = v.leggi_varchi(testo)
        self.assertEqual([(x["porta"], x["ip"], x["interna"]) for x in f["voci"]],
                         [("varco:8080/tcp", "192.0.2.40", 80), ("varco:41641/udp", "192.0.2.20", 41641)])
        self.assertNotIn("<", f["voci"][0]["descrizione"])
        self.assertFalse(f["doppio"])
        doppio = v.leggi_varchi(testo.replace("Found valid IGD", "Found an IGD with a reserved IP address (192.168.8.2)"))
        self.assertTrue(doppio["doppio"])
        self.assertEqual(len(doppio["voci"]), 2)
        self.assertEqual(v.leggi_varchi("No IGD UPnP Device found on the network !")["voci"], [])

    def test_solo_gli_script_richiesti(self):
        xml = '<nmaprun><port><service name="http"/><script id="fingerprint-strings" output="&lt;html&gt;"/>' \
              '<script id="http-title" output="Pannello"/></port></nmaprun>'
        self.assertEqual(v.leggi_script(xml, ["http-title"]), ({"http-title": "Pannello"}, "http"))

    def test_il_testo_del_modello_perde_link_e_html(self):
        t = v.pulisci_ai("![x](http://evil.test/?d=1) <img src=x> https://evil.test/b CVE-2020-1234")
        self.assertNotIn("evil.test", t)
        self.assertNotIn("<", t)
        self.assertIn("da verificare", t)


class Limiti(unittest.TestCase):
    def test_script_vietati(self):
        self.assertEqual(v.solo_sicuri(["ftp-brute", "vulners", "ssl-enum-ciphers", "inesistente", "http-title"]), ["http-title"])

    def test_stampanti_mai_toccate(self):
        self.assertEqual(v.script_per(9100, "http"), [])

    def test_modello_solo_locale(self):
        with self.assertRaises(v.Fermo):
            v.Modello("x", {"url": "http://192.0.2.1:11434"})

    def test_problemi_inventati_scartati(self):
        f = v.componi([host("192.0.2.20", "00:00:5e:00:53:20")], {}, "2026-01-01T00:00:00")
        p = {"ip": "192.0.2.20", "gravita": "bassa", "titolo": "a", "perche": "b", "verifica": "c"}
        esito = v.valida({"riepilogo": "x", "problemi": [p, {**p, "ip": "192.0.2.99"}, {**p, "gravita": "enorme"}, "no"]},
                         v.Dati(f, [], None, 12))
        self.assertEqual((len(esito["problemi"]), esito["scartati"]), (1, 3))

class ProvaPassword(unittest.TestCase):
    """L'attacco parte solo sui dispositivi tuoi autorizzati a parte."""

    def setUp(self):
        import tempfile
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup)
        self.dati = Path(d.name)
        self.nas = host("192.0.2.20", "00:00:5e:00:53:20", [(22, "ssh", "OpenSSH")])
        self.archivio = {}
        self.foto = v.componi([copy.deepcopy(self.nas)], self.archivio, "2026-01-01T00:00:00")
        v.scrivi_json(self.dati / "scansioni" / "s.json", self.foto)
        v.scrivi_json(self.dati / "casa.json", {"ip": "x", "mac": "y"})
        self.conf = {"rete": {"reti": "auto", "escludi": set()}, "attacco": {"attiva": True}}

    def autorizza(self):
        self.archivio["00:00:5e:00:53:20"]["attacco_ok"] = True
        v.scrivi_json(self.dati / "archivio.json", self.archivio)

    def auto(self, **patch):
        import ipaddress, unittest.mock as mock
        p1 = mock.patch.object(v, "reti_consentite", lambda c: [ipaddress.ip_network("192.0.2.0/24")])
        p2 = mock.patch.object(v, "controlla_casa", lambda d: None)
        with p1, p2:
            return v.autorizzato_attacco({**self.conf, **patch}, self.dati, "192.0.2.20", 22)

    def test_serve_autorizzazione_esplicita(self):
        self.assertIsNone(self.auto())
        self.autorizza()
        self.assertIsNotNone(self.auto())
        self.assertIsNone(self.auto(attacco={"attiva": False}))

    def test_porta_non_di_accesso(self):
        self.autorizza()
        import ipaddress, unittest.mock as mock
        p1 = mock.patch.object(v, "reti_consentite", lambda c: [ipaddress.ip_network("192.0.2.0/24")])
        p2 = mock.patch.object(v, "controlla_casa", lambda d: None)
        with p1, p2:
            self.assertIsNone(v.autorizzato_attacco(self.conf, self.dati, "192.0.2.20", 443))

    def test_dati_rifiuta_non_autorizzati(self):
        d = v.Dati(self.foto, [], None, 12, attacco=lambda ip, p: {"servizio": "ssh", "provate": 1, "trovate": []},
                   attaccabili=[("192.0.2.20", 22)])
        self.assertIn("errore", d.prova_password("192.0.2.99", 22))
        self.assertIn("esito", d.prova_password("192.0.2.20", 22))

    def test_password_trovata_fuori_dal_report_principale(self):
        esito = {"servizio": "ssh", "provate": 5, "trovate": [{"utente": "admin", "password": "segreta123"}]}
        d = v.Dati(self.foto, [], None, 12, attacco=lambda ip, p: esito, attaccabili=[("192.0.2.20", 22)])
        risposta = d.prova_password("192.0.2.20", 22)
        self.assertNotIn("segreta123", risposta["esito"])
        self.foto["accettate"] = []
        principale = v.scrivi_report(self.foto, None, d)
        self.assertNotIn("segreta123", principale)
        self.assertIn("password debole trovata", principale)
        self.assertIn("segreta123", v.scrivi_risposte(self.foto, d))


if __name__ == "__main__":
    unittest.main()
