const express = require("express");
const router = express.Router();
const db = require("../config/db");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const bcrypt = require("bcrypt");

// ✅ 1. Inscription
router.post("/signup", async (req, res) => {
  const { nom, prenom, email, password } = req.body;

  if (!nom || !prenom || !email || !password)
    return res.status(400).send("Tous les champs sont obligatoires.");

  const hashedPassword = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO utilisateur (nom, prenom, email, password) VALUES (?, ?, ?, ?)",
    [nom, prenom, email, hashedPassword],
    (err) => {
      if (err) {
        console.error(err);
        return res.status(500).send("Erreur lors de l’inscription.");
      }
      res.send("Inscription réussie ✅");
    }
  );
});

// ✅ 2. Connexion
router.post("/signin", (req, res) => {
  const { email, password } = req.body;

  db.query("SELECT * FROM utilisateur WHERE email = ?", [email], async (err, results) => {
    if (err) return res.status(500).send("Erreur serveur.");
    if (results.length === 0) return res.status(404).send("Utilisateur introuvable.");

    const user = results[0];
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) return res.status(401).send("Mot de passe incorrect.");

    res.send(`Bienvenue ${user.prenom} ${user.nom} 🎉`);
  });
});

// ✅ 3. Mot de passe oublié
router.post("/forgot-password", (req, res) => {
  const { email } = req.body;

  if (!email) return res.status(400).send("Veuillez saisir votre email.");

  // Vérifier si l’utilisateur existe
  db.query("SELECT * FROM utilisateur WHERE email = ?", [email], (err, results) => {
    if (err) return res.status(500).send("Erreur serveur.");
    if (results.length === 0) return res.status(404).send("Email introuvable.");

    // Générer un token unique
    const token = crypto.randomBytes(32).toString("hex");
    const expires_at = new Date(Date.now() + 15 * 60 * 1000); // 15 min

    // Enregistrer le token
    db.query(
      "INSERT INTO password_resets (email, token, expires_at) VALUES (?, ?, ?)",
      [email, token, expires_at],
      (err) => {
        if (err) return res.status(500).send("Erreur d’enregistrement du token.");

        // Configurer Nodemailer
        const transporter = nodemailer.createTransport({
          service: "gmail",
          auth: {
            user: "tonemail@gmail.com", // ⚠️ ton email Gmail
            pass: "mot_de_passe_application", // ⚠️ ton mot de passe d’application Gmail
          },
        });

        const resetLink = `http://localhost:3000/reset-password.html?token=${token}`;

        const mailOptions = {
          from: "tonemail@gmail.com",
          to: email,
          subject: "Réinitialisation de mot de passe",
          html: `
            <h2>Réinitialisation de mot de passe</h2>
            <p>Bonjour,</p>
            <p>Cliquez sur le lien suivant pour réinitialiser votre mot de passe :</p>
            <a href="${resetLink}">${resetLink}</a>
            <p>⚠️ Ce lien expire dans 15 minutes.</p>
          `,
        };

        transporter.sendMail(mailOptions, (err) => {
          if (err) {
            console.error(err);
            return res.status(500).send("Erreur lors de l’envoi de l’email.");
          }
          res.send("Email envoyé ✅ Vérifiez votre boîte de réception 📧");
        });
      }
    );
  });
});

// ✅ 4. Réinitialisation du mot de passe
router.post("/reset-password", async (req, res) => {
  const { token, password } = req.body;

  if (!token || !password)
    return res.status(400).send("Token et mot de passe requis.");

  db.query("SELECT * FROM password_resets WHERE token = ?", [token], async (err, results) => {
    if (err) return res.status(500).send("Erreur serveur.");
    if (results.length === 0) return res.status(400).send("Token invalide.");

    const reset = results[0];

    if (new Date(reset.expires_at) < new Date())
      return res.status(400).send("Lien expiré.");

    const hashedPassword = await bcrypt.hash(password, 10);

    // Mise à jour du mot de passe
    db.query(
      "UPDATE utilisateur SET password = ? WHERE email = ?",
      [hashedPassword, reset.email],
      (err) => {
        if (err) return res.status(500).send("Erreur lors de la mise à jour du mot de passe.");

        // Supprimer le token utilisé
        db.query("DELETE FROM password_resets WHERE email = ?", [reset.email]);
        res.send("Mot de passe réinitialisé avec succès ✅");
      }
    );
  });
});

module.exports = router;
