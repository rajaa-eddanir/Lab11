# LAB 11 : Bypass de la Détection de Root Android avec Frida (Hooks Java & Natif)



##  Présentation du Lab
Ce document retrace les étapes de l'audit de sécurité effectué sur l'application **Uncrackable Level 2**. L'objectif principal était de neutraliser les barrières de sécurité (Root Detection) qui empêchent l'analyse dynamique, en utilisant des techniques de hooking via Frida.

##  Configuration Technique
* **Cible :** `owasp.mstg.uncrackable2`
* **Framework :** Frida 17.9.1
* **Communication :** ADB (Android Debug Bridge)

---

##  Workflow de l'Audit

### Étape 1 : Initialisation du Serveur de Diagnostic
Pour interagir avec le processus de l'application, nous avons déployé le `frida-server` sur l'appareil. Cette phase est cruciale pour établir un pont entre la machine d'audit et l'environnement Android.

![Configuration initiale du serveur](Lab11_R/phase1.png)

### Étape 2 : Analyse des Mécanismes de Défense
Au démarrage, l'application exécute un test d'intégrité. S'il détecte un environnement "compromis" (Root), une alerte bloque l'accès et force la fermeture du programme.

![Alerte de sécurité native](Lab11_R/root_detection.png)

### Étape 3 : Établissement de la Liaison de Données
Nous avons configuré le port forwarding pour stabiliser la connexion Remote et identifié le nom du package cible pour l'injection.

![Liaison ADB et vérification process](Lab11_R/phase3.png)

### Étape 4 : Instrumentation Dynamique (Hooking)
Le script `bypass_root.js` a été conçu pour agir sur deux couches :
1. **Couche Applicative (Java) :** Interception de la boîte de dialogue pour éviter l'affichage de l'erreur.
2. **Couche Système (Natif) :** Désactivation des fonctions de terminaison de processus.

![Lancement de l'injection Frida](Lab11_R/frida_bypass.png)

Une fois injecté, le script confirme le succès des hooks sur la console.

![Logs de confirmation du script](Lab11_R/phase4.png)

### Étape 5 : Résultat Final
L'application est désormais "aveugle" face au root. Elle reste ouverte, nous permettant d'accéder librement à l'interface de saisie du code secret pour la suite du test d'intrusion.

![Accès réussi à l'application](Lab11_R/bypass_confirmed.png)

---

##  Script d'Instrumentation Utilisé
```javascript
/* * Script personnalisé pour Rajaa Eddanir
 * Objectif : Stabilisation et Bypass Uncrackable L2
 */

Java.perform(function() {
    console.log("[*] Initialisation du Bypass...");

    // Neutralisation de l'UI de détection
    var MainActivity = Java.use("sg.vantagepoint.uncrackable2.MainActivity");
    MainActivity.a.overload("java.lang.String").implementation = function(msg) {
        console.log("[+] Message de sécurité intercepté : " + msg);
    };

    // Prévention de la fermeture forcée
    var System = Java.use("java.lang.System");
    System.exit.implementation = function(code) {
        console.log("[!] Blocage de la tentative de fermeture (Code: " + code + ")");
    };
});

// Surveillance des appels natifs (libc)
var checkNative = setInterval(function() {
    var strncmpAddr = Module.findExportByName("libc.so", "strncmp");
    if (strncmpAddr) {
        clearInterval(checkNative);
        console.log("[+] Hook natif prêt sur strncmp");
        
        Interceptor.attach(strncmpAddr, {
            onEnter: function (args) {
                try {
                    var s1 = args[0].readUtf8String();
                    var s2 = args[1].readUtf8String();
                    if (s1.length > 15 || s2.length > 15) {
                        console.log("\n[SECRET FOUND]");
                        console.log("Input: " + s1 + " | Target: " + s2 + "\n");
                    }
                } catch (e) {}
            }
        });
    }
}, 150);