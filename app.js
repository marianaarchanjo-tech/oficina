const express = require('express');
const mysql = require('mysql2/promise');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

// 1. Configuração do Banco de Dados
const conn = mysql.createPool({
  database: 'oficina_db',
  user: 'root',
  password: '',
  host: 'localhost'
});

// 2. Inicialização e Configuração do Express
const APP = express();
APP.use(express.static('public'));
APP.use(express.json());
APP.use(express.urlencoded({ extended: true }));
APP.set('view engine', 'ejs');
APP.set('views', './views');

// 3. Configuração da Sessão com tempo de expiração de 30 minutos
APP.use(session({
  secret: 'chave_secreta_oficina_2026',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 60 * 1000 } // 30 minutos
}));

APP.use((req, res, next) => {
  if (req.session && req.session.usuario) {
    res.locals.sessaoRestanteMs = req.session.cookie.expires
      ? Math.max(0, new Date(req.session.cookie.expires).getTime() - Date.now())
      : (req.session.cookie.maxAge || 30 * 60 * 1000);
  } else {
    res.locals.sessaoRestanteMs = null;
  }
  next();
});

// 4. Funções de Criptografia AES-256 para o CPF (LGPD)
const ALGORITHM = 'aes-256-cbc';
const CHAVE = crypto.scryptSync('chave_secreta_oficina_2026', 'salt', 32);

function criptografarCPF(cpf) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv(ALGORITHM, CHAVE, iv);
  let encrypted = cipher.update(cpf, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  return iv.toString('hex') + ':' + encrypted;
}

function descriptografarCPF(encryptedCPF) {
  if (!encryptedCPF || !encryptedCPF.includes(':')) return encryptedCPF;
  const [ivHex, encrypted] = encryptedCPF.split(':');
  const iv = Buffer.from(ivHex, 'hex');
  const decipher = crypto.createDecipheriv(ALGORITHM, CHAVE, iv);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

// 5. Middleware para verificar se o usuário está logado
function verificarLogin(req, res, next) {
  if (!req.session.usuario) {
    return res.redirect('/login');
  }
  next();
}

// =======================================
// ROTAS DE AUTENTICAÇÃO E TELA PRINCIPAL
// =======================================
APP.get('/login', (req, res) => {
  res.render('login.ejs', { erro: null, sucesso: null });
});

APP.post('/login', async (req, res) => {
  const { email, senha } = req.body;

  const [rows] = await conn.query(
    'SELECT * FROM usuario WHERE email = ?',
    [email]
  );

  if (rows.length === 0 || !bcrypt.compareSync(senha, rows[0].senha)) {
    return res.render('login.ejs', {
      erro: 'E-mail ou senha inválidos.',
      sucesso: null
    });
  }

  req.session.usuario = {
    id: rows[0].id_usuario,
    nome: rows[0].nome
  };
  res.redirect('/');
});

APP.post('/cadastrar', async (req, res) => {
  const { nome, email, senha } = req.body;

  try {
    const senhaHash = bcrypt.hashSync(senha, 10);
    await conn.query(
      'INSERT INTO usuario (nome, email, senha) VALUES (?, ?, ?)',
      [nome, email, senhaHash]
    );
    res.render('login.ejs', {
      erro: null,
      sucesso: 'Usuário cadastrado com sucesso! Faça login.'
    });
  } catch (err) {
    console.log('ERRO NO CADASTRO:', err);
    res.render('login.ejs', {
      erro: 'E-mail já cadastrado ou erro ao salvar.',
      sucesso: null
    });
  }
});

APP.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

APP.get('/', verificarLogin, (req, res) => {
  res.render('home.ejs', { usuario: req.session.usuario });
});

// =======================================
// ROTAS DE CLIENTES
// =======================================
APP.get('/cliente/lista', verificarLogin, async (req, res) => {
  const busca = req.query.busca || '';
  const cmd = busca
    ? 'SELECT * FROM cliente WHERE Nome LIKE ? OR email LIKE ?'
    : 'SELECT * FROM cliente';
  const params = busca ? [`%${busca}%`, `%${busca}%`] : [];
  const [dados] = await conn.query(cmd, params);

  dados.forEach(cliente => {
    const cpfBruto = cliente.CPF || cliente.cpf;
    const cpfLimpo = descriptografarCPF(cpfBruto);
    cliente.CPF = cpfLimpo;
    cliente.cpf = cpfLimpo;
  });

  res.render('clientes/lista.ejs', { dados, busca, usuario: req.session.usuario });
});

APP.get('/cliente/criar', verificarLogin, (req, res) => {
  res.render('clientes/criar.ejs', { usuario: req.session.usuario });
});

APP.post('/cliente/criar', verificarLogin, async (req, res) => {
  const { nome, cpf, telefone, email } = req.body;
  const cpfCriptografado = criptografarCPF(cpf);
  const cmd = 'INSERT INTO cliente (Nome, CPF, telefone, email) VALUES (?, ?, ?, ?)';
  await conn.query(cmd, [nome, cpfCriptografado, telefone, email]);
  res.redirect('/cliente/lista');
});

APP.get('/cliente/editar/:id', verificarLogin, async (req, res) => {
  const id = req.params.id;
  const [rows] = await conn.query('SELECT * FROM cliente WHERE id_cliente = ?', [id]);
  if (rows.length === 0) {
    return res.redirect('/cliente/lista');
  }
  const dado = rows[0];
  const cpfLimpo = descriptografarCPF(dado.CPF || dado.cpf);
  dado.CPF = cpfLimpo;
  dado.cpf = cpfLimpo;

  res.render('clientes/editar.ejs', { dado, usuario: req.session.usuario });
});

APP.post('/cliente/editar', verificarLogin, async (req, res) => {
  const { id, nome, cpf, telefone, email } = req.body;
  const cpfCriptografado = criptografarCPF(cpf);
  const cmd = 'UPDATE cliente SET Nome = ?, CPF = ?, telefone = ?, email = ? WHERE id_cliente = ?';
  await conn.query(cmd, [nome, cpfCriptografado, telefone, email, id]);

  res.redirect('/cliente/lista');
});

APP.get('/cliente/apagar/:id', verificarLogin, async (req, res) => {
  const id = req.params.id;
  const [rows] = await conn.query('SELECT * FROM cliente WHERE id_cliente = ?', [id]);

  if (rows.length === 0) {
    return res.redirect('/cliente/lista');
  }

  res.render('clientes/apagar.ejs', { dado: rows[0], usuario: req.session.usuario });
});

APP.post('/cliente/apagar', verificarLogin, async (req, res) => {
  const { id } = req.body;
  await conn.query('DELETE FROM cliente WHERE id_cliente = ?', [id]);

  res.redirect('/cliente/lista');
});

// =======================================
// ROTAS DE VEÍCULOS
// =======================================
APP.get('/veiculo/lista', verificarLogin, async (req, res) => {
  const busca = req.query.busca || '';
  const sql = `
    SELECT v.*, c.Nome AS nome_cliente
    FROM veiculo v
    LEFT JOIN cliente c ON v.id_cliente = c.id_cliente
    ${busca ? 'WHERE v.placa LIKE ? OR v.modelo LIKE ? OR c.Nome LIKE ?' : ''}
  `;
  const params = busca ? [`%${busca}%`, `%${busca}%`, `%${busca}%`] : [];
  const [dados] = await conn.query(sql, params);

  res.render('veiculos/listar.ejs', { dados, busca, usuario: req.session.usuario });
});

APP.get('/veiculo/criar', verificarLogin, async (req, res) => {
  const [clientes] = await conn.query('SELECT id_cliente, Nome FROM cliente');
  res.render('veiculos/criar.ejs', { clientes, usuario: req.session.usuario });
});

APP.post('/veiculo/criar', verificarLogin, async (req, res) => {
  const { placa, id_cliente, marca, modelo, ano } = req.body;
  await conn.query(
    'INSERT INTO veiculo (placa, id_cliente, marca, modelo, ano) VALUES (?, ?, ?, ?, ?)',
    [placa, id_cliente, marca, modelo, ano]
  );
  res.redirect('/veiculo/lista');
});

APP.post('/veiculo/apagar/:id', verificarLogin, async (req, res) => {
  await conn.query('DELETE FROM veiculo WHERE id_veiculo = ?', [req.params.id]);
  res.redirect('/veiculo/lista');
});

// =======================================
// ROTAS DE AGENDAMENTOS
// =======================================
APP.get('/agendamento/lista', verificarLogin, async (req, res) => {
  const busca = req.query.busca || '';
  const sql = `
    SELECT a.id_agendamento, a.data_agendamento, a.servico,
           v.placa, v.marca, v.modelo, c.Nome AS nome_cliente
    FROM agendamento a
    LEFT JOIN veiculo v ON a.id_veiculo = v.id_veiculo
    LEFT JOIN cliente c ON v.id_cliente = c.id_cliente
    ${busca ? 'WHERE a.servico LIKE ? OR v.placa LIKE ? OR c.Nome LIKE ?' : ''}
    ORDER BY a.data_agendamento DESC
  `;
  const params = busca ? [`%${busca}%`, `%${busca}%`, `%${busca}%`] : [];
  const [dados] = await conn.query(sql, params);

  res.render('agendamentos/lista.ejs', { dados, busca, usuario: req.session.usuario });
});

APP.get('/agendamento/criar', verificarLogin, async (req, res) => {
  const [veiculos] = await conn.query(`
    SELECT v.id_veiculo, v.placa, v.modelo, c.Nome AS nome_cliente
    FROM veiculo v
    INNER JOIN cliente c ON v.id_cliente = c.id_cliente
  `);
  res.render('agendamentos/criar.ejs', { veiculos, usuario: req.session.usuario });
});

APP.post('/agendamento/criar', verificarLogin, async (req, res) => {
  const { data_agendamento, servico, id_veiculo } = req.body;
  await conn.query(
    'INSERT INTO agendamento (data_agendamento, servico, id_veiculo) VALUES (?, ?, ?)',
    [data_agendamento, servico, id_veiculo]
  );
  res.redirect('/agendamento/lista');
});

APP.post('/agendamento/apagar/:id', verificarLogin, async (req, res) => {
  await conn.query('DELETE FROM agendamento WHERE id_agendamento = ?', [req.params.id]);
  res.redirect('/agendamento/lista');
});

// =======================================
// INICIALIZAÇÃO DO SERVIDOR
// =======================================
APP.listen(3000, () => {
  console.log('Servidor rodando em http://localhost:3000');
});