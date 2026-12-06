# ============================================================
# IMPORTAÇÕES
# ============================================================

from sqlalchemy import (
    create_engine, ForeignKey, select, Numeric, Text,
    Column, Integer, String, DateTime, UniqueConstraint, Boolean
)

# Ferramentas para relacionamentos, criação de sessões e modelos ORM.
from sqlalchemy.orm import relationship, sessionmaker, scoped_session, declarative_base

# Funções SQL, como a geração automática da data e hora atual.
from sqlalchemy.sql import func

# Funções para gerar e verificar hashes de senhas.
from werkzeug.security import generate_password_hash, check_password_hash

# Tipo de dado utilizado para armazenar datas sem horário.
from sqlalchemy import Date


# ============================================================
# CONEXÃO COM O BANCO DE DADOS
# ============================================================

# Cria a conexão com o banco SQLite.
# echo=True permite visualizar no terminal os comandos SQL executados.
engine = create_engine('sqlite:///investimento.db', echo=True)

# Classe-base utilizada para declarar todos os modelos do banco.
Base = declarative_base()

# Cria uma sessão que pode ser compartilhada dentro do contexto da aplicação.
db_session = scoped_session(sessionmaker(bind=engine))


# ============================================================
# USUÁRIOS
# ============================================================

class Usuario(Base):
    # Nome da tabela no banco de dados.
    __tablename__ = 'usuarios'

    # Identificador único do usuário.
    id_usuario = Column(Integer, primary_key=True, autoincrement=True)

    # Nome completo do usuário.
    nome = Column(String(100), nullable=False)

    # CPF do usuário. Não permite valores repetidos.
    cpf = Column(String(100), nullable=False, unique=True)

    # E-mail do usuário. Não permite valores repetidos.
    email = Column(String(100), nullable=False, unique=True)

    # Armazena o hash da senha, nunca a senha em texto puro.
    senha_hash = Column(String(255), nullable=False)

    # Define o tipo de perfil do usuário.
    # Por padrão, todo novo usuário será cadastrado como usuario.
    perfil = Column(String(50), nullable=False, default='usuario')

    # Data e horário em que a conta foi criada.
    data_cadastro = Column(DateTime, nullable=False, server_default=func.now())

    # Data e horário do último acesso.
    last_login = Column(DateTime, nullable=True)

    # Telefone de contato do usuário.
    telefone = Column(String(100), nullable=False)

    # Caminho ou endereço da imagem de perfil.
    foto_perfil = Column(String(255), nullable=True)

    # Status atual da conta.
    status = Column(String(100), nullable=True)

    # Pequena descrição sobre o usuário.
    biografia = Column(String(255), nullable=True)

    # Indica se o usuário confirmou o endereço de e-mail.
    email_verificado = Column(Boolean, nullable=False, default=False)

    # --------------------------------------------------------
    # VERIFICAÇÃO DE E-MAIL
    # --------------------------------------------------------

    # Hash do token enviado ao usuário para confirmar o e-mail.
    email_token_hash = Column(String(64), nullable=True)

    # Data e horário em que o token de confirmação deixa de ser válido.
    email_token_expira_em = Column(DateTime, nullable=True)

    # --------------------------------------------------------
    # ALTERAÇÃO DE SENHA
    # --------------------------------------------------------

    # Guarda temporariamente o hash da nova senha até a confirmação.
    senha_pendente_hash = Column(String(255), nullable=True)

    # Hash do token enviado para confirmar a alteração da senha.
    senha_token_hash = Column(String(64), nullable=True)

    # Data e horário em que o token de alteração de senha expira.
    senha_token_expira_em = Column(DateTime, nullable=True)

    # --------------------------------------------------------
    # MÉTODOS DE SENHA
    # --------------------------------------------------------

    # Recebe uma senha e armazena seu hash no banco de dados.
    def set_senha_hash(self, senha):
        self.senha_hash = generate_password_hash(senha)

    # Compara a senha informada com o hash armazenado.
    # Retorna True se a senha estiver correta.
    def check_password_hash(self, senha):
        return check_password_hash(self.senha_hash, senha)

    # --------------------------------------------------------
    # SERIALIZAÇÃO COMPLETA
    # --------------------------------------------------------

    # Transforma os dados do usuário em um dicionário.
    # Pode ser utilizado para retornar informações em JSON.
    def serialize(self):
        return {
            "id_usuario": self.id_usuario,
            "nome": self.nome,
            "email": self.email,
            "perfil": self.perfil,
            "data_cadastro": self.data_cadastro.strftime("%d/%m/%Y %H:%M:%S") if self.data_cadastro else None,
            "cpf": self.cpf,
            "last_login": self.last_login.strftime("%d/%m/%Y %H:%M:%S") if self.last_login else None,
            "foto_perfil": self.foto_perfil,
            "status": self.status,
            "biografia": self.biografia,
            "telefone": self.telefone
        }

    # --------------------------------------------------------
    # SERIALIZAÇÃO PÚBLICA
    # --------------------------------------------------------

    # Retorna somente informações que podem ser exibidas publicamente.
    # Não inclui CPF, e-mail, telefone ou informações de autenticação.
    def serialize_public(self):
        return {
            "id_usuario": self.id_usuario,
            "nome": self.nome,
            "foto_perfil": self.foto_perfil,
            "biografia": self.biografia
        }


# ============================================================
# EMPRESAS
# ============================================================

class Empresa(Base):
    # Tabela responsável por armazenar as empresas disponíveis no sistema.
    __tablename__ = 'empresas'

    # Identificador único da empresa.
    id_empresa = Column(Integer, primary_key=True, autoincrement=True)

    # Nome da empresa.
    nome_empresa = Column(String(255), nullable=False)

    # Código de negociação da empresa na bolsa.
    # Deve ser único para evitar empresas duplicadas.
    ticker = Column(String(20), nullable=False, unique=True)

    # Setor econômico em que a empresa atua.
    setor = Column(String(100), nullable=True)

    # Tipo de ação, como ON ou PN.
    tipo_acao = Column(String(50), nullable=True)

    # Valor de mercado da empresa.
    valor_mercado = Column(Numeric(20, 2), nullable=True)

    # Patrimônio líquido da empresa.
    patrimonio = Column(Numeric(20, 2), nullable=True)

    # Total de ativos da empresa.
    ativos = Column(Numeric(20, 2), nullable=True)

    # Lucro líquido da empresa.
    lucro_liquido = Column(Numeric(20, 2), nullable=True)

    # Total de dividendos pagos nos últimos 12 meses.
    dividendos_12m = Column(Numeric(20, 2), nullable=True)

    # Percentual do lucro distribuído aos acionistas.
    payout = Column(Numeric(10, 2), nullable=True)

    # Dividend Yield: indicador de rendimento dos dividendos.
    dy = Column(Numeric(10, 2), nullable=True)

    # Indicadores de rentabilidade da empresa.
    roe = Column(Numeric(10, 2), nullable=True)
    roa = Column(Numeric(10, 2), nullable=True)
    roic = Column(Numeric(10, 2), nullable=True)

    # Valor da dívida da empresa.
    divida = Column(Numeric(20, 2), nullable=True)

    # Relatório ou informações adicionais sobre a empresa.
    relatorio = Column(Text, nullable=True)

    # Data da última atualização.
    # onupdate atualiza automaticamente o campo quando o registro é alterado.
    data_atualizacao = Column(DateTime, nullable=False, server_default=func.now(), onupdate=func.now())


# ============================================================
# RELAÇÃO ENTRE USUÁRIOS E EMPRESAS
# ============================================================

class Usuario_empresa(Base):
    # Tabela intermediária que relaciona usuários às empresas.
    # Permite que vários usuários acompanhem várias empresas.
    __tablename__ = 'usuario_empresas'

    # Impede que o mesmo usuário adicione a mesma empresa mais de uma vez.
    __table_args__ = (
        UniqueConstraint('fk_id_usuario', 'fk_id_empresa', name='uq_usuario_empresa'),
    )

    # Identificador único do relacionamento.
    id_usuario_empresa = Column(Integer, primary_key=True, autoincrement=True)

    # Chave estrangeira que identifica o usuário.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Chave estrangeira que identifica a empresa.
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)

    # Data em que o usuário adicionou a empresa.
    data_adicao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COTAÇÕES DE AÇÕES
# ============================================================

class Cotacao(Base):
    # Armazena o histórico de preços das ações.
    __tablename__ = 'cotacoes'

    # Identificador único da cotação.
    id_cotacao = Column(Integer, primary_key=True, autoincrement=True)

    # Empresa à qual a cotação pertence.
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)

    # Preço da ação na abertura do pregão.
    preco_abertura = Column(Numeric(18, 4), nullable=False)

    # Preço da ação no fechamento do pregão.
    preco_fechamento = Column(Numeric(18, 4), nullable=False)

    # Maior preço alcançado no período.
    preco_maximo = Column(Numeric(18, 4), nullable=False)

    # Menor preço alcançado no período.
    preco_minimo = Column(Numeric(18, 4), nullable=False)

    # Quantidade ou valor de negociações realizadas.
    volume_negociado = Column(Numeric(20, 2), nullable=False)

    # Data e horário da cotação.
    data_cotacao = Column(DateTime, nullable=False)


# ============================================================
# INDICADORES FINANCEIROS DAS EMPRESAS
# ============================================================

class Indicador_financeiro(Base):
    # Armazena indicadores financeiros de uma empresa em determinado momento.
    __tablename__ = 'indicadores_financeiros'

    # Identificador único do indicador.
    id_indicador = Column(Integer, primary_key=True, autoincrement=True)

    # Empresa à qual os indicadores pertencem.
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)

    # Indicadores de rentabilidade.
    roic = Column(Numeric(18, 4), nullable=False)
    roe = Column(Numeric(18, 4), nullable=False)
    roa = Column(Numeric(18, 4), nullable=False)

    # Informações patrimoniais e financeiras.
    divida = Column(Numeric(20, 2), nullable=False)
    patrimonio = Column(Numeric(20, 2), nullable=False)
    lucro_liquido = Column(Numeric(20, 2), nullable=False)

    # Percentual do lucro distribuído aos acionistas.
    payout = Column(Numeric(10, 2), nullable=False)

    # Data em que os indicadores foram registrados.
    data_adicao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# INVESTIMENTOS
# ============================================================

class Investimento(Base):
    # Representa a carteira ou conjunto de investimentos de um usuário.
    __tablename__ = 'investimentos'

    # Identificador único do investimento.
    id_investimento = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário proprietário desse investimento.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Categoria do investimento.
    # Pode identificar, por exemplo, uma carteira de ações ou renda fixa.
    categoria = Column(String(50), nullable=False)

    # Situação atual do investimento.
    status_investimento = Column(String(100), nullable=False)

    # Data de criação do registro.
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# INVESTIMENTOS EM AÇÕES
# ============================================================

class Investimento_acao(Base):
    # Armazena as compras de ações realizadas dentro de um investimento.
    __tablename__ = 'investimentos_acoes'

    # Identificador único da compra.
    id_investimento_acao = Column(Integer, primary_key=True, autoincrement=True)

    # Empresa cujas ações foram compradas.
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=False)

    # Carteira ou investimento ao qual a compra pertence.
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)

    # Quantidade de ações adquiridas.
    num_acoes = Column(Numeric(20, 2), nullable=False)

    # Preço pago por ação.
    preco_acao = Column(Numeric(18, 4), nullable=False)

    # Quantidade de lotes adquiridos.
    lote = Column(Numeric(20, 2), nullable=False)

    # Data da compra.
    data_compra = Column(DateTime, nullable=False)


# ============================================================
# INVESTIMENTOS EM RENDA FIXA
# ============================================================

class Renda_fixa(Base):
    # Armazena as características e os valores de um investimento em renda fixa.
    __tablename__ = 'rendas_fixas'

    # Identificador único do investimento em renda fixa.
    id_renda_fixa = Column(Integer, primary_key=True, autoincrement=True)

    # Carteira à qual o investimento em renda fixa pertence.
    fk_id_investimento = Column(
        Integer,
        ForeignKey('investimentos.id_investimento'),
        nullable=False
    )

    # --------------------------------------------------------
    # CARACTERÍSTICAS DO PRODUTO
    # --------------------------------------------------------

    # Tipo do produto, como CDB, LCI, LCA ou Tesouro Direto.
    tipo = Column(String(100), nullable=False)

    # Índice utilizado como referência de rentabilidade.
    # Exemplos: CDI, IPCA ou SELIC.
    indexador = Column(String(50), nullable=False)

    # Modalidade da taxa contratada.
    # Exemplos: PREFIXADA, POS_FIXADA ou HIBRIDA.
    modalidade_taxa = Column(String(50), nullable=False)

    # --------------------------------------------------------
    # TAXAS CONTRATADAS
    # --------------------------------------------------------

    # Taxa contratada do investimento.
    taxa = Column(Numeric(20, 6), nullable=False)

    # Percentual aplicado sobre o indexador.
    # Utilizado, por exemplo, em produtos que pagam determinado percentual do CDI.
    percentual_indexador = Column(Numeric(10, 6), nullable=True)

    # --------------------------------------------------------
    # PRAZO E LIQUIDEZ
    # --------------------------------------------------------

    # Prazo do investimento.
    tempo = Column(Numeric(20, 2), nullable=False)

    # Condições de liquidez do produto.
    # Deve ser validado pela aplicação para evitar valores inconsistentes.
    liquidez = Column(String(50), nullable=False)

    # Data em que o dinheiro foi aplicado.
    data_aplicacao = Column(DateTime, nullable=False)

    # Data em que termina o período de carência, quando existente.
    data_carencia = Column(DateTime, nullable=True)

    # Data de vencimento do investimento.
    data_vencimento = Column(DateTime, nullable=False)

    # --------------------------------------------------------
    # CONDIÇÕES ADICIONAIS
    # --------------------------------------------------------

    # Instituição ou entidade emissora do título.
    emissor = Column(String(150), nullable=True)

    # Código utilizado para identificar o título.
    codigo_titulo = Column(String(100), nullable=True)

    # Convenção utilizada no cálculo da rentabilidade.
    convencao_calculo = Column(String(20), nullable=True)

    # Indica se o título possui pagamento de cupons semestrais.
    cupom_semestral = Column(Boolean, nullable=False, default=False)

    # Taxa de custódia cobrada sobre o investimento, quando aplicável.
    taxa_custodia = Column(Numeric(10, 6), nullable=True)

    # Taxa de administração cobrada pela instituição, quando aplicável.
    taxa_administracao = Column(Numeric(10, 6), nullable=True)

    # --------------------------------------------------------
    # VALORES FINANCEIROS
    # --------------------------------------------------------

    # Valor inicialmente aplicado.
    valor_investido = Column(Numeric(20, 2), nullable=False)

    # Lucro calculado ou registrado para o investimento.
    lucro = Column(Numeric(20, 2), nullable=False)

    # Percentual de rentabilidade do investimento.
    percentual_rentabilidade = Column(Numeric(20, 2), nullable=False)

    # Valor final calculado ou registrado.
    valor_final = Column(Numeric(20, 2), nullable=False)


# ============================================================
# ÍNDICES ECONÔMICOS
# ============================================================

class Indice_economico(Base):
    # Cadastro dos índices econômicos utilizados nos cálculos.
    # Exemplos: CDI, IPCA e SELIC.
    __tablename__ = 'indices_economicos'

    # Identificador único do índice.
    id_indice = Column(Integer, primary_key=True, autoincrement=True)

    # Código de identificação do índice.
    # Não permite códigos duplicados.
    codigo = Column(String(30), nullable=False, unique=True)

    # Nome completo do índice econômico.
    nome = Column(String(100), nullable=False)

    # Frequência de divulgação do índice.
    # Exemplos: diária, mensal ou anual.
    periodicidade = Column(String(30), nullable=False)

    # Unidade utilizada para representar o valor.
    unidade_valor = Column(String(30), nullable=False)

    # Instituição ou fonte responsável pelos dados.
    fonte = Column(String(150), nullable=False)

    # Data da última atualização do cadastro.
    data_atualizacao = Column(
        DateTime,
        nullable=False,
        server_default=func.now(),
        onupdate=func.now()
    )


# ============================================================
# HISTÓRICO DOS ÍNDICES ECONÔMICOS
# ============================================================

class Historico_indice(Base):
    # Armazena os valores históricos dos índices econômicos.
    __tablename__ = 'historicos_indices'

    # Impede que o mesmo índice tenha dois registros para a mesma data.
    __table_args__ = (
        UniqueConstraint(
            'fk_id_indice',
            'data_referencia',
            name='uq_indice_data'
        ),
    )

    # Identificador único do registro histórico.
    id_historico_indice = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Índice econômico ao qual o registro pertence.
    fk_id_indice = Column(
        Integer,
        ForeignKey('indices_economicos.id_indice'),
        nullable=False
    )

    # Data à qual o valor econômico se refere.
    data_referencia = Column(Date, nullable=False)

    # Data em que o valor foi oficialmente divulgado.
    data_publicacao = Column(Date, nullable=True)

    # Valor registrado para o índice na data de referência.
    valor = Column(Numeric(20, 10), nullable=False)

    # Fonte específica do registro.
    fonte_registro = Column(String(150), nullable=False)

    # Data e horário em que o sistema coletou o dado.
    data_coleta = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


# ============================================================
# FAIXAS TRIBUTÁRIAS
# ============================================================

class Faixa_tributaria(Base):
    # Armazena regras de tributação aplicáveis aos produtos financeiros.
    # Permite manter diferentes alíquotas conforme o produto e o prazo.
    __tablename__ = 'faixas_tributarias'

    # Identificador único da faixa tributária.
    id_faixa_tributaria = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Produto financeiro ao qual a regra se aplica.
    tipo_produto = Column(String(100), nullable=False)

    # Tipo de imposto, como IR ou IOF.
    tipo_imposto = Column(String(20), nullable=False)

    # Perfil do investidor.
    # Por padrão, considera pessoa física (PF).
    perfil_investidor = Column(
        String(30),
        nullable=False,
        default='PF'
    )

    # Prazo mínimo, em dias, para aplicação da alíquota.
    prazo_min_dias = Column(Integer, nullable=False)

    # Prazo máximo, em dias.
    # Pode ser nulo quando não existir limite máximo.
    prazo_max_dias = Column(Integer, nullable=True)

    # Percentual do imposto aplicável à faixa.
    aliquota = Column(Numeric(10, 6), nullable=False)

    # Base utilizada para calcular o imposto.
    base_calculo = Column(String(50), nullable=False)

    # Data em que a regra tributária começa a valer.
    data_inicio_vigencia = Column(Date, nullable=False)

    # Data em que a regra deixa de valer.
    data_fim_vigencia = Column(Date, nullable=True)


# ============================================================
# HISTÓRICO DOS INVESTIMENTOS
# ============================================================

class Historico_investimento(Base):
    # Registra a evolução financeira de cada investimento.
    __tablename__ = 'historicos_investimentos'

    # Identificador único do registro histórico.
    id_historico_investimento = Column(Integer, primary_key=True, autoincrement=True)

    # Investimento ao qual o histórico pertence.
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)

    # Valor atual do investimento no momento do registro.
    valor_atual = Column(Numeric(20, 2), nullable=False)

    # Valor anterior registrado.
    valor_anterior = Column(Numeric(20, 2), nullable=False)

    # Valor originalmente investido.
    valor_investido = Column(Numeric(20, 2), nullable=False)

    # Lucro acumulado até o registro.
    lucro = Column(Numeric(20, 2), nullable=False)

    # Rentabilidade percentual acumulada.
    rentabilidade_percentual = Column(Numeric(20, 2), nullable=False)

    # Data e horário do registro histórico.
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COTAÇÕES DE TÍTULOS PÚBLICOS
# ============================================================

class Cotacao_titulo_publico(Base):
    # Armazena preços e taxas históricas de títulos públicos.
    # Pode ser utilizada para simular o valor de venda antecipada.
    __tablename__ = 'cotacoes_titulos_publicos'

    # Impede registros duplicados do mesmo título na mesma data.
    __table_args__ = (
        UniqueConstraint(
            'codigo_titulo',
            'data_referencia',
            name='uq_titulo_data'
        ),
    )

    # Identificador único da cotação.
    id_cotacao_titulo = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Código de identificação do título público.
    codigo_titulo = Column(String(100), nullable=False)

    # Data à qual a cotação se refere.
    data_referencia = Column(Date, nullable=False)

    # Preço unitário de compra do título.
    preco_compra_unitario = Column(Numeric(20, 8), nullable=True)

    # Preço unitário de venda do título.
    preco_venda_unitario = Column(Numeric(20, 8), nullable=True)

    # Taxa anual praticada na compra.
    taxa_compra_anual = Column(Numeric(20, 8), nullable=True)

    # Taxa anual praticada na venda.
    taxa_venda_anual = Column(Numeric(20, 8), nullable=True)

    # Fonte responsável pelos dados da cotação.
    fonte = Column(String(150), nullable=False)


# ============================================================
# MOVIMENTAÇÕES DE RENDA FIXA
# ============================================================

class Movimentacao_renda_fixa(Base):
    # Registra movimentações realizadas em um investimento de renda fixa.
    # Pode armazenar aplicações, resgates e outras movimentações.
    __tablename__ = 'movimentacoes_renda_fixa'

    # Identificador único da movimentação.
    id_movimentacao = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Investimento de renda fixa relacionado à movimentação.
    fk_id_renda_fixa = Column(
        Integer,
        ForeignKey('rendas_fixas.id_renda_fixa'),
        nullable=False
    )

    # Tipo da movimentação realizada.
    tipo = Column(String(50), nullable=False)

    # Valor financeiro movimentado.
    valor = Column(Numeric(20, 2), nullable=False)

    # Data em que a movimentação ocorreu.
    data_movimentacao = Column(DateTime, nullable=False)

    # Descrição complementar da movimentação.
    descricao = Column(String(255), nullable=True)

    # Data em que a movimentação foi cadastrada no sistema.
    data_registro = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


# ============================================================
# SIMULAÇÕES DE RENDA FIXA
# ============================================================

class Simulacao_renda_fixa(Base):
    # Armazena as configurações de uma simulação de renda fixa.
    # Permite separar simulações históricas de projeções futuras.
    __tablename__ = 'simulacoes_renda_fixa'

    # Identificador único da simulação.
    id_simulacao_renda_fixa = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Investimento utilizado como base da simulação.
    fk_id_renda_fixa = Column(
        Integer,
        ForeignKey('rendas_fixas.id_renda_fixa'),
        nullable=False
    )

    # Modo da simulação, como HISTORICO ou PROJECAO.
    modo = Column(String(30), nullable=False)

    # Data utilizada como referência para iniciar os cálculos.
    data_base = Column(Date, nullable=False)

    # --------------------------------------------------------
    # PREMISSAS DE PROJEÇÃO
    # --------------------------------------------------------

    # CDI anual considerado na projeção, quando aplicável.
    cdi_projetado = Column(Numeric(10, 6), nullable=True)

    # IPCA considerado na projeção, quando aplicável.
    ipca_projetado = Column(Numeric(10, 6), nullable=True)

    # SELIC considerada na projeção, quando aplicável.
    selic_projetada = Column(Numeric(10, 6), nullable=True)

    # Observações adicionais sobre a simulação.
    observacao = Column(Text, nullable=True)

    # Data e horário em que a simulação foi criada.
    data_criacao = Column(
        DateTime,
        nullable=False,
        server_default=func.now()
    )


# ============================================================
# CENÁRIOS DE RESGATE DE RENDA FIXA
# ============================================================

class Cenario_resgate_renda_fixa(Base):
    # Armazena os resultados de diferentes datas de resgate
    # de uma mesma simulação de renda fixa.
    __tablename__ = 'cenarios_resgate_renda_fixa'

    # Impede que uma simulação tenha dois cenários para a mesma data.
    __table_args__ = (
        UniqueConstraint(
            'fk_id_simulacao_renda_fixa',
            'data_resgate',
            name='uq_simulacao_data_resgate'
        ),
    )

    # Identificador único do cenário de resgate.
    id_cenario_resgate = Column(
        Integer,
        primary_key=True,
        autoincrement=True
    )

    # Simulação à qual o cenário de resgate pertence.
    fk_id_simulacao_renda_fixa = Column(
        Integer,
        ForeignKey(
            'simulacoes_renda_fixa.id_simulacao_renda_fixa'
        ),
        nullable=False
    )

    # Data em que o resgate está sendo simulado.
    data_resgate = Column(Date, nullable=False)

    # Situação do resgate.
    # Pode indicar, por exemplo, se o resgate é permitido ou não.
    status_resgate = Column(String(50), nullable=False)

    # Valor bruto antes dos descontos.
    valor_bruto = Column(Numeric(20, 2), nullable=True)

    # Valor do Imposto de Renda.
    imposto_ir = Column(Numeric(20, 2), nullable=True)

    # Valor do IOF, quando aplicável.
    imposto_iof = Column(Numeric(20, 2), nullable=True)

    # Outros custos relacionados ao resgate.
    custos = Column(Numeric(20, 2), nullable=True)

    # Valor final após os descontos.
    valor_liquido = Column(Numeric(20, 2), nullable=True)

    # Lucro líquido obtido após impostos e custos.
    lucro_liquido = Column(Numeric(20, 2), nullable=True)

    # Rentabilidade percentual líquida.
    rentabilidade_percentual = Column(
        Numeric(20, 6),
        nullable=True
    )

    # Indica se o resultado veio de dados históricos ou de projeção.
    origem_resultado = Column(String(30), nullable=True)

    # Observações adicionais sobre o cenário.
    observacao = Column(Text, nullable=True)


# ============================================================
# HISTÓRICO DA CARTEIRA
# ============================================================

class Historico_carteira(Base):
    # Armazena a evolução geral de uma carteira de investimentos.
    __tablename__ = 'historicos_carteiras'

    # Identificador único do registro histórico da carteira.
    id_historico_carteira = Column(Integer, primary_key=True, autoincrement=True)

    # Carteira à qual o histórico pertence.
    fk_id_investimento = Column(Integer, ForeignKey('investimentos.id_investimento'), nullable=False)

    # Valor total da carteira.
    valor_total = Column(Numeric(20, 2), nullable=False)

    # Valor total relacionado às ações.
    total_acoes = Column(Numeric(20, 2), nullable=False)

    # Lucro total da carteira.
    lucro_total = Column(Numeric(20, 2), nullable=False)

    # Rentabilidade percentual total.
    rentabilidade_total = Column(Numeric(20, 2), nullable=False)

    # Data e horário do registro.
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# SIMULAÇÕES GERAIS
# ============================================================

class Simulacao(Base):
    # Armazena as simulações gerais criadas pelos usuários.
    __tablename__ = 'simulacoes'

    # Identificador único da simulação.
    id_simulacao = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário responsável pela simulação.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Nome escolhido para a simulação.
    nome_simulacao = Column(String(100), nullable=False)

    # Descrição ou observações sobre a simulação.
    descricao = Column(Text, nullable=True)

    # Data de criação da simulação.
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# ITENS DAS SIMULAÇÕES
# ============================================================

class Item_simulacao(Base):
    # Armazena os ativos ou produtos que fazem parte de uma simulação.
    __tablename__ = 'itens_simulacoes'

    # Identificador único do item.
    id_item_simulacao = Column(Integer, primary_key=True, autoincrement=True)

    # Simulação à qual o item pertence.
    fk_id_simulacao = Column(Integer, ForeignKey('simulacoes.id_simulacao'), nullable=False)

    # Empresa relacionada ao item, quando for um ativo empresarial.
    fk_id_empresa = Column(Integer, ForeignKey('empresas.id_empresa'), nullable=True)

    # Tipo do ativo simulado.
    tipo_ativo = Column(String(50), nullable=False)

    # Valor inicialmente investido.
    valor_investido = Column(Numeric(20, 2), nullable=False)

    # Quantidade do ativo, quando aplicável.
    quantidade = Column(Numeric(20, 4), nullable=True)

    # Preço unitário do ativo, quando aplicável.
    preco_unitario = Column(Numeric(18, 4), nullable=True)

    # Taxa utilizada na simulação, quando aplicável.
    taxa = Column(Numeric(10, 2), nullable=True)

    # Prazo considerado na simulação.
    prazo = Column(Integer, nullable=True)

    # Valor final estimado.
    valor_final_estimado = Column(Numeric(20, 2), nullable=False)

    # Rentabilidade estimada para o item.
    rentabilidade_estimada = Column(Numeric(10, 2), nullable=False)


# ============================================================
# CATEGORIAS FINANCEIRAS
# ============================================================

class Categoria_financeira(Base):
    # Permite que cada usuário organize suas receitas e despesas
    # em categorias próprias.
    __tablename__ = 'categorias_financeiras'

    # Identificador único da categoria.
    id_categoria = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário proprietário da categoria.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Nome da categoria.
    nome = Column(String(100), nullable=False)

    # Tipo da categoria, como receita ou despesa.
    tipo = Column(String(50), nullable=False)

    # Descrição complementar.
    descricao = Column(String(255), nullable=True)


# ============================================================
# MOVIMENTAÇÕES FINANCEIRAS
# ============================================================

class Movimentacao_financeira(Base):
    # Registra receitas e despesas dos usuários.
    __tablename__ = 'movimentacoes_financeiras'

    # Identificador único da movimentação.
    id_movimentacao = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário responsável pela movimentação.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Categoria financeira relacionada.
    fk_id_categoria = Column(Integer, ForeignKey('categorias_financeiras.id_categoria'), nullable=False)

    # Tipo da movimentação, como receita ou despesa.
    tipo = Column(String(50), nullable=False)

    # Descrição da movimentação.
    descricao = Column(String(255), nullable=True)

    # Valor movimentado.
    valor = Column(Numeric(20, 2), nullable=False)

    # Data em que a movimentação aconteceu.
    data_movimentacao = Column(DateTime, nullable=False)

    # Data em que a movimentação foi cadastrada.
    data_registro = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# ORÇAMENTOS
# ============================================================

class Orcamento(Base):
    # Define limites de gastos para categorias financeiras.
    __tablename__ = 'orcamentos'

    # Identificador único do orçamento.
    id_orcamento = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário proprietário do orçamento.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Categoria à qual o limite se aplica.
    fk_id_categoria = Column(Integer, ForeignKey('categorias_financeiras.id_categoria'), nullable=False)

    # Valor máximo planejado para gastar.
    valor_limite = Column(Numeric(20, 2), nullable=False)

    # Mês de referência do orçamento.
    mes_referencia = Column(Integer, nullable=False)

    # Ano de referência do orçamento.
    ano_referencia = Column(Integer, nullable=False)


# ============================================================
# METAS FINANCEIRAS
# ============================================================

class Meta_financeira(Base):
    # Permite que o usuário crie objetivos financeiros.
    __tablename__  = 'metas_financeiras'

    # Identificador único da meta.
    id_meta = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário responsável pela meta.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Nome da meta.
    nome_meta = Column(String(100), nullable=False)

    # Descrição do objetivo.
    descricao = Column(Text, nullable=True)

    # Valor que o usuário pretende alcançar.
    valor_objetivo = Column(Numeric(20, 2), nullable=False)

    # Valor já acumulado para a meta.
    valor_atual = Column(Numeric(20, 2), nullable=False, default=0)

    # Data em que a meta foi iniciada.
    data_inicio = Column(DateTime, nullable=False)

    # Data limite para alcançar o objetivo.
    data_limite = Column(DateTime, nullable=True)

    # Situação atual da meta.
    status = Column(String(50), nullable=False)


# ============================================================
# APORTES DAS METAS
# ============================================================

class Aporte_meta(Base):
    # Registra os valores adicionados a uma meta financeira.
    __tablename__  = 'aportes_metas'

    # Identificador único do aporte.
    id_aporte = Column(Integer, primary_key=True, autoincrement=True)

    # Meta financeira que recebeu o aporte.
    fk_id_meta = Column(Integer, ForeignKey('metas_financeiras.id_meta'), nullable=False)

    # Valor adicionado à meta.
    valor = Column(Numeric(20, 2), nullable=False)

    # Data e horário do aporte.
    data_aporte = Column(DateTime, nullable=False, server_default=func.now())

    # Descrição complementar do aporte.
    descricao = Column(String(255), nullable=True)


# ============================================================
# PLANEJAMENTO FINANCEIRO
# ============================================================

class Planejamento_financeiro(Base):
    # Armazena informações do planejamento financeiro de cada usuário.
    __tablename__  = 'planejamentos_financeiros'

    # Identificador único do planejamento.
    id_planejamento = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário proprietário do planejamento.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Renda mensal do usuário.
    renda_mensal = Column(Numeric(20, 2), nullable=False)

    # Estimativa de gastos mensais.
    gasto_mensal_estimado = Column(Numeric(20, 2), nullable=False)

    # Percentual da renda destinado à poupança.
    percentual_poupanca = Column(Numeric(10, 2), nullable=False)

    # Valor planejado para a reserva de emergência.
    valor_reserva_emergencia = Column(Numeric(20, 2), nullable=False)

    # Data da última atualização do planejamento.
    data_atualizacao = Column(DateTime, nullable=False, server_default=func.now(), onupdate=func.now())


# ============================================================
# COMUNIDADE - POSTAGENS
# ============================================================

class Postagem(Base):
    # Armazena publicações feitas pelos usuários na comunidade.
    __tablename__  = 'postagens'

    # Identificador único da postagem.
    id_postagem = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário que criou a publicação.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Texto da publicação.
    texto_publicacao = Column(Text, nullable=False)

    # Define quem pode visualizar a publicação.
    # Por padrão, a publicação é pública.
    visibilidade = Column(String(50), nullable=False, default='PUBLICO')

    # Data e horário da publicação.
    data_publicacao = Column(DateTime, nullable=False, server_default=func.now())

    # Situação da publicação.
    status = Column(String(50), nullable=False, default='ATIVO')


# ============================================================
# COMUNIDADE - COMENTÁRIOS
# ============================================================

class Comentario(Base):
    # Armazena comentários feitos nas publicações.
    __tablename__  = 'comentarios'

    # Identificador único do comentário.
    id_comentario = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário que escreveu o comentário.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Publicação que recebeu o comentário.
    fk_id_postagem = Column(Integer, ForeignKey('postagens.id_postagem'), nullable=False)

    # Conteúdo escrito no comentário.
    conteudo = Column(Text, nullable=False)

    # Data e horário do comentário.
    data_comentario = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COMUNIDADE - CURTIDAS
# ============================================================

class Curtida(Base):
    # Registra as curtidas dos usuários nas publicações.
    __tablename__ = 'curtidas'

    # Identifica o usuário que curtiu.
    # Também faz parte da chave primária composta.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)

    # Identifica a publicação curtida.
    # Junto com o usuário, impede curtidas duplicadas.
    fk_id_postagem = Column(Integer, ForeignKey('postagens.id_postagem'), primary_key=True)

    # Data e horário em que a curtida foi registrada.
    data_curtida = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COMUNIDADE - SALAS DE CHAT
# ============================================================

class Sala_chat(Base):
    # Armazena as salas de conversa em grupo.
    __tablename__ = 'salas_chat'

    # Identificador único da sala.
    id_sala = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário responsável pela criação da sala.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Nome da sala.
    nome = Column(String(100), nullable=False)

    # Descrição da finalidade da sala.
    descricao = Column(String(255), nullable=True)

    # Situação atual da sala.
    status = Column(String(50), nullable=False, default='ATIVO')

    # Data e horário de criação.
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COMUNIDADE - PARTICIPANTES DAS SALAS
# ============================================================

class Participante_sala(Base):
    # Relaciona usuários às salas de chat.
    # Um usuário pode participar de várias salas e uma sala pode
    # possuir vários usuários.
    __tablename__ = 'participantes_salas'

    # Sala da qual o usuário participa.
    # Faz parte da chave primária composta.
    fk_id_sala = Column(Integer, ForeignKey('salas_chat.id_sala'), primary_key=True)

    # Usuário participante da sala.
    # Junto com o identificador da sala, evita registros duplicados.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)

    # Data em que o usuário entrou na sala.
    data_entrada = Column(DateTime, nullable=False, server_default=func.now())

    # Situação da participação.
    status = Column(String(50), nullable=False, default='ATIVO')


# ============================================================
# COMUNIDADE - CONVERSAS PRIVADAS
# ============================================================

class Conversa_privada(Base):
    # Representa uma conversa privada entre usuários.
    __tablename__ = 'conversa_privada'

    # Identificador único da conversa.
    id_conversa_privada = Column(Integer, primary_key=True, autoincrement=True)

    # Data e horário de criação da conversa.
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())

    # Situação atual da conversa.
    status = Column(String(50), nullable=False, default='ATIVO')


# ============================================================
# COMUNIDADE - PARTICIPANTES DAS CONVERSAS
# ============================================================

class Participante_conversa(Base):
    # Relaciona usuários às conversas privadas.
    # Permite identificar quem participa de cada conversa.
    __tablename__ = 'participantes_conversas'

    # Conversa privada da qual o usuário participa.
    fk_id_conversa = Column(Integer, ForeignKey('conversa_privada.id_conversa_privada'), primary_key=True)

    # Usuário participante.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)

    # Data em que o usuário entrou na conversa.
    data_entrada = Column(DateTime, nullable=False, server_default=func.now())

    # Situação da participação.
    status = Column(String(50), nullable=False, default='ATIVO')


# ============================================================
# COMUNIDADE - SOLICITAÇÕES DE CONVERSA
# ============================================================

class Solicitacao_conversa(Base):
    # Registra pedidos para iniciar uma conversa privada.
    __tablename__ = 'solicitacoes_conversas'

    # Identificador único da solicitação.
    id_solicitacao = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário que enviou a solicitação.
    fk_id_remetente = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Usuário que recebeu a solicitação.
    fk_id_destinatario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Situação da solicitação.
    # Por padrão, começa como pendente.
    status = Column(String(50), nullable=False, default='PENDENTE')

    # Data em que a solicitação foi criada.
    data_solicitacao = Column(DateTime, nullable=False, server_default=func.now())

    # Data em que o destinatário respondeu.
    data_resposta = Column(DateTime, nullable=True)


# ============================================================
# COMUNIDADE - MENSAGENS
# ============================================================

class Mensagem(Base):
    # Armazena mensagens enviadas em salas ou conversas privadas.
    __tablename__ = 'mensagens'

    # Identificador único da mensagem.
    id_mensagem = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário responsável pelo envio.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Sala de chat à qual a mensagem pertence.
    # Pode ser nulo quando a mensagem for privada.
    fk_id_sala = Column(Integer, ForeignKey('salas_chat.id_sala'), nullable=True)

    # Conversa privada à qual a mensagem pertence.
    # Pode ser nulo quando a mensagem for enviada em uma sala.
    fk_id_conversa = Column(Integer, ForeignKey('conversa_privada.id_conversa_privada'), nullable=True)  # <-- Atualize aqui também

    # Conteúdo da mensagem.
    conteudo = Column(Text, nullable=False)

    # Data e horário do envio.
    data_envio = Column(DateTime, nullable=False, server_default=func.now())

    # Situação da mensagem.
    status = Column(String(50), nullable=False, default='ENVIADA')


# ============================================================
# COMUNIDADE - BLOQUEIOS DE USUÁRIOS
# ============================================================

class Bloqueio_usuario(Base):
    # Registra quando um usuário bloqueia outro usuário.
    __tablename__ = 'bloqueios_usuarios'

    # Usuário que realizou o bloqueio.
    fk_id_bloqueador = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)

    # Usuário que foi bloqueado.
    fk_id_bloqueado = Column(Integer, ForeignKey('usuarios.id_usuario'), primary_key=True)

    # Data e horário do bloqueio.
    data_bloqueio = Column(DateTime, nullable=False, server_default=func.now())

    # Motivo opcional do bloqueio.
    motivo = Column(String(255), nullable=True)


# ============================================================
# COMUNIDADE - DENÚNCIAS
# ============================================================

class Denuncia(Base):
    # Registra denúncias realizadas pelos usuários.
    __tablename__ = 'denuncias'

    # Identificador único da denúncia.
    id_denuncia = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário que realizou a denúncia.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Tipo do conteúdo denunciado.
    # Pode identificar uma postagem, comentário ou usuário.
    tipo_alvo = Column(String(50), nullable=False)

    # Identificador do conteúdo denunciado.
    id_alvo = Column(Integer, nullable=False)

    # Motivo principal da denúncia.
    motivo = Column(String(100), nullable=False)

    # Descrição complementar da denúncia.
    descricao = Column(Text, nullable=True)

    # Situação da denúncia.
    # Por padrão, começa como pendente.
    status = Column(String(50), nullable=False, default='PENDENTE')

    # Data e horário em que a denúncia foi registrada.
    data_denuncia = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# COMUNIDADE - NOTIFICAÇÕES
# ============================================================

class Notificacao(Base):
    # Armazena notificações destinadas aos usuários.
    __tablename__ = 'notificacoes'

    # Identificador único da notificação.
    id_notificacao = Column(Integer, primary_key=True, autoincrement=True)

    # Usuário que receberá a notificação.
    fk_id_usuario = Column(Integer, ForeignKey('usuarios.id_usuario'), nullable=False)

    # Categoria ou tipo da notificação.
    tipo = Column(String(50), nullable=False)

    # Título exibido na notificação.
    titulo = Column(String(100), nullable=False)

    # Conteúdo ou mensagem da notificação.
    conteudo = Column(Text, nullable=False)

    # Indica se a notificação foi lida.
    # 0 representa não lida e 1 representa lida, conforme a lógica da aplicação.
    lida = Column(Integer, nullable=False, default=0)

    # Data e horário de criação da notificação.
    data_criacao = Column(DateTime, nullable=False, server_default=func.now())


# ============================================================
# INICIALIZAÇÃO DO BANCO DE DADOS
# ============================================================

def inicializar_banco():
    # Cria as tabelas declaradas nos modelos que ainda não existem.
    # Atenção: create_all não altera automaticamente tabelas existentes.
    Base.metadata.create_all(engine)


# Executa a inicialização somente quando este arquivo
# é executado diretamente, e não quando é importado por outro módulo.
if __name__ == '__main__':
    inicializar_banco()

    # Exibe uma mensagem de confirmação no terminal.
    print("Base de dados inicializado com sucesso!!!")