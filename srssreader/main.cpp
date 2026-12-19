/* ============================================================================
   SRSS Reader - Qt 5.12 desktop client for PHP-SRSS (tt-rss compatible API)
   ----------------------------------------------------------------------------
   - sign in to your SRSS server (remembers server + login, password optional)
   - feeds tree: All / Fresh / Starred, your categories and feeds with unread
     counts, in your order; drag feeds (also onto another category) and
     categories to reorder - saved on the server, same as the web page
   - headlines (unread / all), article view, star, mark read / unread,
     open in browser, mark a feed / view as read
   - Refresh fetches every feed now; the automatic refresh fetches the feeds
     whose interval is up (set per feed or the site default)
   - subscribe / unsubscribe, categories, per-feed refresh interval + category
   - OPML import / export
   - Dark / Light / System theme
   Keys: J/K next/previous article, S star, M read/unread, R refresh,
         O open in browser, Ctrl+F filter headlines
   Build:  qmake srss-reader.pro && make     (Qt 5.12+, widgets + network)
   ============================================================================ */
#include <QtWidgets>
#include <QtNetwork>
#include <functional>

/* ------------------------------------------------------------------ API */
class Api : public QObject {
    Q_OBJECT
public:
    typedef std::function<void(bool ok, const QJsonValue &content, const QString &err)> Cb;
    QNetworkAccessManager nam;
    QString server, user, password, sid;
    int pending = 0;
    explicit Api(QObject *p = 0) : QObject(p) {}

    QUrl endpoint() const {
        QString s = server.trimmed();
        if (!s.contains(QLatin1String("://"))) s = QLatin1String("https://") + s;
        QUrl u(s);
        QUrlQuery q(u); q.removeAllQueryItems(QLatin1String("op")); q.addQueryItem(QLatin1String("op"), QLatin1String("api"));
        u.setQuery(q);
        return u;
    }
    void raw(const QString &op, QJsonObject body, Cb cb, int timeoutMs = 60000) {
        body.insert(QLatin1String("op"), op);
        if (!sid.isEmpty() && op != QLatin1String("login")) body.insert(QLatin1String("sid"), sid);
        QNetworkRequest rq(endpoint());
        rq.setHeader(QNetworkRequest::ContentTypeHeader, QLatin1String("application/json"));
        rq.setRawHeader("User-Agent", "SRSS-Reader/1.0");
        QNetworkReply *r = nam.post(rq, QJsonDocument(body).toJson(QJsonDocument::Compact));
        ++pending; emit busyChanged();
        QTimer *t = new QTimer(r); t->setSingleShot(true);
        connect(t, &QTimer::timeout, r, &QNetworkReply::abort);
        t->start(timeoutMs);
        connect(r, &QNetworkReply::finished, this, [this, r, cb]() {
            --pending; emit busyChanged();
            r->deleteLater();
            const QByteArray data = r->readAll();
            if (r->error() != QNetworkReply::NoError && data.isEmpty()) { cb(false, QJsonValue(), r->errorString()); return; }
            QJsonParseError pe; const QJsonDocument d = QJsonDocument::fromJson(data, &pe);
            if (!d.isObject()) { cb(false, QJsonValue(), QLatin1String("not an SRSS server answer (check the URL)")); return; }
            const QJsonObject o = d.object();
            const QJsonValue c = o.value(QLatin1String("content"));
            if (o.value(QLatin1String("status")).toInt() != 0) cb(false, c, c.toObject().value(QLatin1String("error")).toString(QLatin1String("error")));
            else cb(true, c, QString());
        });
    }
    /* a call that signs in again by itself when the session has expired */
    void call(const QString &op, const QJsonObject &body, Cb cb, int timeoutMs = 60000) {
        raw(op, body, [this, op, body, cb, timeoutMs](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok && err == QLatin1String("NOT_LOGGED_IN") && !password.isEmpty()) {
                login([this, op, body, cb, timeoutMs](bool lok, const QString &lerr) {
                    if (!lok) { cb(false, QJsonValue(), lerr); return; }
                    raw(op, body, cb, timeoutMs);
                });
                return;
            }
            cb(ok, c, err);
        }, timeoutMs);
    }
    void login(std::function<void(bool, const QString &)> done) {
        QJsonObject b; b.insert(QLatin1String("user"), user); b.insert(QLatin1String("password"), password);
        raw(QLatin1String("login"), b, [this, done](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { done(false, err.startsWith(QLatin1String("LOGIN_ERROR")) ? QLatin1String("Wrong login or password") + err.mid(11) : err); return; }
            sid = c.toObject().value(QLatin1String("session_id")).toString();
            done(true, QString());
        });
    }
signals:
    void busyChanged();
};

/* ----------------------------------------------------------- roles */
enum { RoleKind = Qt::UserRole + 1, RoleId, RoleUnread };   // kind: 0 view, 1 category, 2 feed
enum { KView = 0, KCat = 1, KFeed = 2 };

/* --------------------------------------------- feed tree with drag & drop */
class FeedTree : public QTreeWidget {
    Q_OBJECT
public:
    explicit FeedTree(QWidget *p = 0) : QTreeWidget(p) {
        setHeaderHidden(true); setColumnCount(2);
        header()->setStretchLastSection(false);
        header()->setSectionResizeMode(0, QHeaderView::Stretch);
        header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        setDragDropMode(QAbstractItemView::InternalMove);
        setDefaultDropAction(Qt::MoveAction);
        setDropIndicatorShown(true);
        setSelectionMode(QAbstractItemView::SingleSelection);
        setContextMenuPolicy(Qt::CustomContextMenu);
        setIndentation(14);
    }
signals:
    void orderChanged();
protected:
    void dragMoveEvent(QDragMoveEvent *e) override {
        QTreeWidget::dragMoveEvent(e);
        if (!e->isAccepted()) return;
        QTreeWidgetItem *src = currentItem();
        QTreeWidgetItem *dst = itemAt(e->pos());
        const DropIndicatorPosition pos = dropIndicatorPosition();
        if (!src || !dst) { e->ignore(); return; }
        const int sk = src->data(0, RoleKind).toInt(), dk = dst->data(0, RoleKind).toInt();
        bool ok = false;
        if (sk == KFeed) ok = (dk == KCat && pos == OnItem) || (dk == KFeed && pos != OnItem);
        else if (sk == KCat) ok = dk == KCat && pos != OnItem && dst->data(0, RoleId).toInt() > 0
                                  && !(pos == AboveItem && dst == firstRealCategory());
        if (!ok) e->ignore();
    }
    void dropEvent(QDropEvent *e) override {
        QTreeWidget::dropEvent(e);
        emit orderChanged();
    }
private:
    QTreeWidgetItem *firstRealCategory() const {
        for (int i = 0; i < topLevelItemCount(); ++i) {
            QTreeWidgetItem *it = topLevelItem(i);
            if (it->data(0, RoleKind).toInt() == KCat && it->data(0, RoleId).toInt() > 0) return it;
        }
        return 0;
    }
};

/* ------------------------------------------------------------- login */
class LoginDialog : public QDialog {
public:
    QLineEdit *server, *user, *pass; QCheckBox *remember; QLabel *err;
    explicit LoginDialog(QWidget *p = 0) : QDialog(p) {
        setWindowTitle(QLatin1String("Sign in - SRSS Reader"));
        QFormLayout *f = new QFormLayout(this);
        server = new QLineEdit(); server->setPlaceholderText(QLatin1String("https://example.com/srss/index.php"));
        user = new QLineEdit(); pass = new QLineEdit(); pass->setEchoMode(QLineEdit::Password);
        remember = new QCheckBox(QLatin1String("Remember password on this computer"));
        err = new QLabel(); err->setStyleSheet(QLatin1String("color:#e5534b")); err->setWordWrap(true);
        f->addRow(QLatin1String("Server"), server); f->addRow(QLatin1String("Login"), user); f->addRow(QLatin1String("Password"), pass);
        f->addRow(QString(), remember); f->addRow(err);
        QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        bb->button(QDialogButtonBox::Ok)->setText(QLatin1String("Sign in"));
        connect(bb, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(bb, &QDialogButtonBox::rejected, this, &QDialog::reject);
        f->addRow(bb);
        resize(460, 0);
    }
};

/* ------------------------------------------------------- main window */
/* ------------------------------------------------------------------ article view with images
   QTextBrowser only loads local images: remote <img> stayed empty. This view downloads them
   (async, cached), resolves relative / protocol-relative / lazy-loaded (data-src, srcset) URLs
   against the article link, follows redirects (never https -> http), and scales big images
   down to the panel width (Qt's rich text ignores CSS max-width). */
class ArticleView : public QTextBrowser {
    Q_OBJECT
public:
    QNetworkAccessManager nam;
    QUrl base;                                  // the article's link: base for relative image URLs
    bool loadImages = true;
    QHash<QString, QImage> cache;               // original images by absolute URL
    QSet<QString> failed, pending;
    QString lastError;
    int fetched = 0;
    QTimer relayoutTimer;
    static const qint64 MaxBytes = 15 * 1024 * 1024;

    explicit ArticleView(QWidget *p = 0) : QTextBrowser(p) {
        relayoutTimer.setSingleShot(true); relayoutTimer.setInterval(120);
        connect(&relayoutTimer, &QTimer::timeout, this, [this]() { refreshImages(); });
    }

    /* lazy-load attributes -> src, srcset -> src, drop width/height so big images can be scaled */
    static QString prepareHtml(const QString &html) {
        static const QRegularExpression imgRe(QLatin1String("<img\\b[^>]*>"), QRegularExpression::CaseInsensitiveOption);
        static const QRegularExpression attrRe(QLatin1String("([a-zA-Z_:][-a-zA-Z0-9_:.]*)\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s\"'>]+)"));
        QString out; int last = 0;
        QRegularExpressionMatchIterator it = imgRe.globalMatch(html);
        while (it.hasNext()) {
            const QRegularExpressionMatch m = it.next();
            out += html.mid(last, m.capturedStart() - last); last = m.capturedEnd();
            QMap<QString, QString> a;
            QRegularExpressionMatchIterator ai = attrRe.globalMatch(m.captured(0));
            while (ai.hasNext()) {
                const QRegularExpressionMatch am = ai.next();
                QString v = am.captured(2);
                if (v.startsWith(QLatin1Char('"')) || v.startsWith(QLatin1Char('\''))) v = v.mid(1, v.size() - 2);
                a.insert(am.captured(1).toLower(), v);
            }
            QString src = a.value(QLatin1String("src")).trimmed();
            const bool placeholder = src.isEmpty() || src.startsWith(QLatin1String("data:")) || src.contains(QLatin1String("blank.gif"))
                                     || src.contains(QLatin1String("pixel.gif")) || src.contains(QLatin1String("spacer.gif"));
            for (const char *k : {"data-src", "data-lazy-src", "data-original", "data-lazy", "data-url"})
                if (placeholder && !a.value(QLatin1String(k)).trimmed().isEmpty()) { src = a.value(QLatin1String(k)).trimmed(); break; }
            if ((src.isEmpty() || src.startsWith(QLatin1String("data:"))) && !a.value(QLatin1String("srcset")).isEmpty()) {
                // srcset "url 480w, url2 800w": take the largest candidate
                int bestW = -1;
                for (const QString &c : a.value(QLatin1String("srcset")).split(QLatin1Char(','), QString::SkipEmptyParts)) {
                    const QStringList parts = c.trimmed().split(QRegularExpression(QLatin1String("\\s+")));
                    if (parts.isEmpty()) continue;
                    int w = parts.size() > 1 ? parts[1].left(parts[1].size() - 1).toInt() : 0;
                    if (w > bestW) { bestW = w; src = parts[0]; }
                }
            }
            if (src.isEmpty()) { out += QLatin1String("<i>[image]</i>"); continue; }
            QString tag = QLatin1String("<img src=\"") + src.toHtmlEscaped() + QLatin1Char('"');
            if (a.contains(QLatin1String("alt"))) tag += QLatin1String(" alt=\"") + a.value(QLatin1String("alt")).toHtmlEscaped() + QLatin1Char('"');
            tag += QLatin1Char('>');
            out += tag;
        }
        out += html.mid(last);
        return out;
    }

    QUrl resolve(const QUrl &u) const {
        QString s = u.toString();
        if (s.startsWith(QLatin1String("//"))) return QUrl((base.scheme().isEmpty() ? QLatin1String("https") : base.scheme()) + QLatin1Char(':') + s);
        if (u.isRelative() && base.isValid()) return base.resolved(u);
        return u;
    }

    int maxWidth() const { return qMax(80, viewport()->width() - 2 * int(document()->documentMargin()) - 12); }
    QImage fitted(const QImage &img) const {
        if (img.width() <= maxWidth()) return img;
        return img.scaledToWidth(maxWidth(), Qt::SmoothTransformation);
    }
    QImage placeholder(const QString &text) const {
        QFontMetrics fm(font());
        const QString t = QStringLiteral("🖼 ") + (text.isEmpty() ? QLatin1String("image unavailable") : text);
        QImage img(qMin(maxWidth(), fm.horizontalAdvance(t) + 16), fm.height() + 10, QImage::Format_ARGB32_Premultiplied);
        img.fill(Qt::transparent);
        QPainter p(&img); p.setPen(palette().color(QPalette::Mid)); p.drawRect(img.rect().adjusted(0, 0, -1, -1));
        p.setPen(palette().color(QPalette::Text)); p.drawText(img.rect(), Qt::AlignCenter, fm.elidedText(t, Qt::ElideRight, img.width() - 8));
        return img;
    }

    void showHtml(const QString &html, const QUrl &articleLink) {
        base = articleLink;
        // a fresh document per article: QTextDocument::clear() keeps the old images as resources
        // (memory grows, and "images off" still showed them). Keep the stylesheet and font.
        QTextDocument *old = document(), *doc = new QTextDocument(this);
        doc->setDefaultStyleSheet(old->defaultStyleSheet());
        doc->setDefaultFont(old->defaultFont());
        doc->setDocumentMargin(old->documentMargin());
        setDocument(doc);                       // the view owns the old one (its child) and deletes it here
        setHtml(loadImages ? prepareHtml(html) : html);
    }

    QVariant loadResource(int type, const QUrl &name) override {
        if (type != QTextDocument::ImageResource) return QTextBrowser::loadResource(type, name);
        const QUrl abs = resolve(name);
        const QString key = abs.toString();
        if (!loadImages) return placeholder(QLatin1String("images off"));
        if (abs.scheme() != QLatin1String("http") && abs.scheme() != QLatin1String("https"))
            return QTextBrowser::loadResource(type, name);
        if (cache.contains(key)) return fitted(cache.value(key));
        if (failed.contains(key)) return placeholder(QString());
        if (abs.scheme() == QLatin1String("https") && !QSslSocket::supportsSsl()) {
            // Qt 5.12 needs the OpenSSL 1.1 libraries for https (Windows/Linux); macOS has its own
            failed.insert(key); lastError = QLatin1String("no SSL support in this Qt build (OpenSSL 1.1 libraries missing)");
            return placeholder(QLatin1String("https image: OpenSSL 1.1 libraries missing"));
        }
        if (!pending.contains(key)) fetch(abs, name);
        return QImage();                        // empty until it arrives; then the document is re-laid out
    }

    void fetch(const QUrl &abs, const QUrl &docName) {
        const QString key = abs.toString();
        pending.insert(key);
        QNetworkRequest rq(abs);
        rq.setRawHeader("User-Agent", "Mozilla/5.0 (compatible; SRSS-Reader/1.1)");
        rq.setRawHeader("Accept", "image/avif,image/webp,image/png,image/jpeg,image/gif,image/*;q=0.8");
        rq.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
        rq.setMaximumRedirectsAllowed(5);
        QNetworkReply *r = nam.get(rq);
        QTimer *t = new QTimer(r); t->setSingleShot(true);
        connect(t, &QTimer::timeout, r, &QNetworkReply::abort);
        t->start(20000);
        connect(r, &QNetworkReply::downloadProgress, r, [r](qint64 got, qint64) { if (got > MaxBytes) r->abort(); });
        const QUrl docUrl = base;
        connect(r, &QNetworkReply::finished, this, [this, r, key, docName, docUrl]() {
            r->deleteLater();
            pending.remove(key);
            QImage img;
            if (r->error() == QNetworkReply::NoError) img = QImage::fromData(r->readAll());
            if (img.isNull()) {
                failed.insert(key);
                lastError = r->error() != QNetworkReply::NoError ? r->errorString()
                          : QLatin1String("unsupported image format (") + r->header(QNetworkRequest::ContentTypeHeader).toString() + QLatin1Char(')');
            } else {
                if (cache.size() > 300) cache.clear();
                cache.insert(key, img);
                ++fetched;
            }
            if (docUrl != base) return;          // the user moved to another article meanwhile: just keep it cached
            document()->addResource(QTextDocument::ImageResource, docName, img.isNull() ? placeholder(QString()) : fitted(img));
            relayoutTimer.start();
        });
    }

    /* re-scale every image of the current article to the panel width and re-lay out */
    void refreshImages() {
        if (!loadImages) return;                // (a scrollbar appearing = a resize: must not bring images back)
        QTextBlock b = document()->begin();
        for (; b.isValid(); b = b.next())
            for (QTextBlock::iterator i = b.begin(); !i.atEnd(); ++i) {
                const QTextImageFormat f = i.fragment().charFormat().toImageFormat();
                if (!f.isValid()) continue;
                const QUrl name(f.name()); const QString key = resolve(name).toString();
                if (cache.contains(key)) document()->addResource(QTextDocument::ImageResource, name, fitted(cache.value(key)));
            }
        document()->markContentsDirty(0, document()->characterCount());
        viewport()->update();
    }
protected:
    void resizeEvent(QResizeEvent *e) override { QTextBrowser::resizeEvent(e); if (e->oldSize().width() != e->size().width()) relayoutTimer.start(); }
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    Api *api;
    FeedTree *tree; QTreeWidget *heads; ArticleView *body; QLabel *artTitle, *artMeta, *statusL;
    QLineEdit *filter;
    QAction *aRefresh, *aMarkRead, *aUnreadOnly, *aStar, *aToggleRead, *aOpen;
    QTimer autoTimer;
    QJsonArray feeds, cats; QJsonObject intervals; int defaultInterval = 3600;
    int curFeed = -4; int curArticle = 0; QJsonObject curArt;
    bool refreshing = false; bool loggedIn = false;

    MainWindow() {
        api = new Api(this);
        setWindowTitle(QLatin1String("SRSS Reader"));
        QSettings s;
        /* ---- toolbar ---- */
        QToolBar *tb = addToolBar(QLatin1String("Main")); tb->setObjectName(QLatin1String("main")); tb->setMovable(false);
        tb->setToolButtonStyle(Qt::ToolButtonTextOnly);
        aRefresh = tb->addAction(QStringLiteral("⟳ Refresh"), this, [this]() { refresh(true); });
        aRefresh->setShortcut(QKeySequence(QLatin1String("R"))); aRefresh->setToolTip(QLatin1String("Fetch all your feeds now (R)"));
        aMarkRead = tb->addAction(QStringLiteral("✓ Mark read"), this, [this]() { markViewRead(); });
        aUnreadOnly = tb->addAction(QLatin1String("Unread only")); aUnreadOnly->setCheckable(true);
        aUnreadOnly->setChecked(s.value(QLatin1String("unreadOnly"), true).toBool());
        connect(aUnreadOnly, &QAction::toggled, this, [this](bool on) { QSettings().setValue(QLatin1String("unreadOnly"), on); loadHeadlines(); });
        tb->addSeparator();
        tb->addAction(QStringLiteral("+ Subscribe…"), this, [this]() { subscribe(); });
        tb->addAction(QStringLiteral("+ Category…"), this, [this]() { addCategory(); });
        QToolButton *more = new QToolButton(); more->setText(QStringLiteral("☰ More")); more->setPopupMode(QToolButton::InstantPopup);
        QMenu *mm = new QMenu(more);
        mm->addAction(QStringLiteral("Import OPML…"), this, [this]() { importOpml(); });
        mm->addAction(QStringLiteral("Export OPML…"), this, [this]() { exportOpml(); });
        mm->addSeparator();
        QMenu *th = mm->addMenu(QLatin1String("Theme"));
        QActionGroup *tg = new QActionGroup(th);
        for (const QString &t : QStringList{QLatin1String("Dark"), QLatin1String("Light"), QLatin1String("System")}) {
            QAction *a = th->addAction(t); a->setCheckable(true); tg->addAction(a);
            a->setChecked(s.value(QLatin1String("theme"), QLatin1String("Dark")).toString() == t);
            connect(a, &QAction::triggered, this, [this, t]() { QSettings().setValue(QLatin1String("theme"), t); applyTheme(t); });
        }
        QMenu *ar = mm->addMenu(QLatin1String("Automatic refresh"));
        QActionGroup *ag = new QActionGroup(ar);
        for (int m : {0, 5, 15, 30, 60}) {
            QAction *a = ar->addAction(m ? QString(QLatin1String("Check every %1 min")).arg(m) : QLatin1String("Off")); a->setCheckable(true); ag->addAction(a);
            a->setChecked(s.value(QLatin1String("autoMinutes"), 5).toInt() == m);
            connect(a, &QAction::triggered, this, [this, m]() { QSettings().setValue(QLatin1String("autoMinutes"), m); setAutoRefresh(m); });
        }
        QAction *aImg = mm->addAction(QLatin1String("Load images in articles"));
        aImg->setCheckable(true); aImg->setChecked(s.value(QLatin1String("loadImages"), true).toBool());
        connect(aImg, &QAction::toggled, this, [this](bool on) {
            QSettings().setValue(QLatin1String("loadImages"), on); body->loadImages = on; showArticle(curArt);
        });
        mm->addSeparator();
        mm->addAction(QLatin1String("Sign out"), this, [this]() { signOut(); });
        more->setMenu(mm); tb->addWidget(more);

        /* ---- layout ---- */
        tree = new FeedTree();
        heads = new QTreeWidget(); heads->setColumnCount(4);
        heads->setHeaderLabels(QStringList{QStringLiteral("★"), QLatin1String("Title"), QLatin1String("Feed"), QLatin1String("Date")});
        heads->setRootIsDecorated(false); heads->setUniformRowHeights(true); heads->setAlternatingRowColors(true);
        heads->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        heads->header()->setSectionResizeMode(1, QHeaderView::Stretch);
        heads->header()->setSectionResizeMode(2, QHeaderView::Interactive);
        heads->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        heads->header()->setStretchLastSection(false);
        heads->setColumnWidth(2, 160);
        filter = new QLineEdit(); filter->setPlaceholderText(QLatin1String("Filter headlines (Ctrl+F)")); filter->setClearButtonEnabled(true);
        connect(filter, &QLineEdit::textChanged, this, [this]() { applyFilter(); });
        onKey(QKeySequence::Find, [this]() { filter->setFocus(); filter->selectAll(); });

        QWidget *artW = new QWidget(); QVBoxLayout *av = new QVBoxLayout(artW); av->setContentsMargins(8, 6, 8, 6);
        artTitle = new QLabel(); artTitle->setWordWrap(true); artTitle->setTextFormat(Qt::RichText); artTitle->setOpenExternalLinks(true);
        QFont tf = artTitle->font(); tf.setPointSizeF(tf.pointSizeF() * 1.35); tf.setBold(true); artTitle->setFont(tf);
        artMeta = new QLabel(); artMeta->setWordWrap(true);
        QHBoxLayout *ab = new QHBoxLayout();
        QPushButton *bStar = new QPushButton(QStringLiteral("☆ Star (S)")), *bRead = new QPushButton(QLatin1String("Mark unread (M)")), *bOpen = new QPushButton(QLatin1String("Open in browser (O)"));
        ab->addWidget(artMeta, 1); ab->addWidget(bStar); ab->addWidget(bRead); ab->addWidget(bOpen);
        body = new ArticleView(); body->setOpenExternalLinks(true); body->setOpenLinks(true);
        body->loadImages = QSettings().value(QLatin1String("loadImages"), true).toBool();
        av->addWidget(artTitle); av->addLayout(ab); av->addWidget(body, 1);
        connect(bStar, &QPushButton::clicked, this, [this]() { toggleStar(); });
        connect(bRead, &QPushButton::clicked, this, [this]() { toggleRead(); });
        connect(bOpen, &QPushButton::clicked, this, [this]() { openInBrowser(); });
        starBtn = bStar; readBtn = bRead;

        QWidget *listW = new QWidget(); QVBoxLayout *lv = new QVBoxLayout(listW); lv->setContentsMargins(0, 0, 0, 0); lv->setSpacing(2);
        lv->addWidget(filter); lv->addWidget(heads, 1);
        QSplitter *right = new QSplitter(Qt::Vertical); right->addWidget(listW); right->addWidget(artW);
        right->setStretchFactor(0, 2); right->setStretchFactor(1, 3);
        QSplitter *main = new QSplitter(Qt::Horizontal); main->addWidget(tree); main->addWidget(right);
        main->setStretchFactor(0, 0); main->setStretchFactor(1, 1); main->setSizes({270, 900});
        setCentralWidget(main);
        splitMain = main; splitRight = right;
        statusL = new QLabel(); statusBar()->addPermanentWidget(statusL);

        /* ---- signals ---- */
        connect(tree, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem *it) {
            if (!it) return;
            const int k = it->data(0, RoleKind).toInt();
            if (k == KCat) return;
            curFeed = it->data(0, RoleId).toInt(); loadHeadlines();
        });
        connect(tree, &FeedTree::orderChanged, this, [this]() { saveOrder(); });
        connect(tree, &QWidget::customContextMenuRequested, this, [this](const QPoint &pt) { treeMenu(pt); });
        connect(heads, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem *it) { if (it) openArticle(it->data(0, RoleId).toInt()); });
        connect(heads, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem *it, int col) { if (col == 0) { heads->setCurrentItem(it); toggleStar(); } });
        onKey(QKeySequence(QLatin1String("J")), [this]() { step(1); });
        onKey(QKeySequence(QLatin1String("K")), [this]() { step(-1); });
        onKey(QKeySequence(QLatin1String("S")), [this]() { toggleStar(); });
        onKey(QKeySequence(QLatin1String("M")), [this]() { toggleRead(); });
        onKey(QKeySequence(QLatin1String("O")), [this]() { openInBrowser(); });
        connect(&autoTimer, &QTimer::timeout, this, [this]() { refresh(false); });
        connect(api, &Api::busyChanged, this, [this]() { statusBar()->showMessage(api->pending ? QStringLiteral("Working…") : QString()); });

        applyTheme(s.value(QLatin1String("theme"), QLatin1String("Dark")).toString());
        restoreGeometry(s.value(QLatin1String("geometry")).toByteArray());
        main->restoreState(s.value(QLatin1String("splitMain")).toByteArray());
        right->restoreState(s.value(QLatin1String("splitRight")).toByteArray());
        showArticle(QJsonObject());
    }
    QPushButton *starBtn, *readBtn; QSplitter *splitMain, *splitRight;
    void onKey(const QKeySequence &k, std::function<void()> f) {      // (Qt 5.12 has no QShortcut(key, parent, lambda))
        QShortcut *sc = new QShortcut(k, this);
        connect(sc, &QShortcut::activated, this, f);
    }

    void closeEvent(QCloseEvent *e) override {
        QSettings s; s.setValue(QLatin1String("geometry"), saveGeometry());
        s.setValue(QLatin1String("splitMain"), splitMain->saveState()); s.setValue(QLatin1String("splitRight"), splitRight->saveState());
        QMainWindow::closeEvent(e);
    }

    void applyTheme(const QString &t) {
        QApplication::setStyle(QStyleFactory::create(QLatin1String("Fusion")));
        QPalette p;
        if (t == QLatin1String("Dark")) {
            p.setColor(QPalette::Window, QColor(21, 26, 35)); p.setColor(QPalette::WindowText, QColor(213, 219, 230));
            p.setColor(QPalette::Base, QColor(14, 17, 22)); p.setColor(QPalette::AlternateBase, QColor(24, 30, 40));
            p.setColor(QPalette::Text, QColor(213, 219, 230)); p.setColor(QPalette::Button, QColor(27, 34, 48));
            p.setColor(QPalette::ButtonText, QColor(213, 219, 230)); p.setColor(QPalette::Highlight, QColor(90, 169, 230));
            p.setColor(QPalette::HighlightedText, QColor(8, 19, 28)); p.setColor(QPalette::ToolTipBase, QColor(27, 34, 48));
            p.setColor(QPalette::ToolTipText, QColor(213, 219, 230)); p.setColor(QPalette::Link, QColor(90, 169, 230));
            p.setColor(QPalette::PlaceholderText, QColor(139, 149, 167));
            p.setColor(QPalette::Disabled, QPalette::Text, QColor(110, 118, 132)); p.setColor(QPalette::Disabled, QPalette::ButtonText, QColor(110, 118, 132));
        } else if (t == QLatin1String("Light")) {
            p = QApplication::style()->standardPalette();
            p.setColor(QPalette::Highlight, QColor(31, 111, 178)); p.setColor(QPalette::Link, QColor(31, 111, 178));
        } else p = QApplication::style()->standardPalette();
        QApplication::setPalette(p);
        themeName = t;
        if (!curArt.isEmpty()) showArticle(curArt);
    }
    QString themeName;

    /* ---------------- sign in ---------------- */
    bool ensureLogin(bool askAlways = false) {
        QSettings s;
        api->server = s.value(QLatin1String("server")).toString();
        api->user = s.value(QLatin1String("user")).toString();
        api->password = s.value(QLatin1String("password")).toString();
        if (!askAlways && !api->server.isEmpty() && !api->password.isEmpty()) {
            bool ok = false; QString err; waitLogin(&ok, &err);
            if (ok) { afterLogin(); return true; }
        }
        LoginDialog d(this);
        d.server->setText(api->server); d.user->setText(api->user); d.remember->setChecked(!api->password.isEmpty());
        for (;;) {
            if (d.exec() != QDialog::Accepted) return false;
            api->server = d.server->text().trimmed(); api->user = d.user->text().trimmed(); api->password = d.pass->text();
            bool ok = false; QString err; waitLogin(&ok, &err);
            if (ok) {
                s.setValue(QLatin1String("server"), api->server); s.setValue(QLatin1String("user"), api->user);
                if (d.remember->isChecked()) s.setValue(QLatin1String("password"), api->password); else s.remove(QLatin1String("password"));
                afterLogin(); return true;
            }
            d.err->setText(err);
        }
    }
    void waitLogin(bool *ok, QString *err) {
        QEventLoop loop;
        api->login([&](bool o, const QString &e) { *ok = o; *err = e; loop.quit(); });
        loop.exec();
    }
    void afterLogin() {
        loggedIn = true;
        setWindowTitle(QString(QLatin1String("SRSS Reader - %1 @ %2")).arg(api->user, QUrl(api->endpoint()).host()));
        loadTree(true);
        setAutoRefresh(QSettings().value(QLatin1String("autoMinutes"), 5).toInt());
    }
    void signOut() {
        api->raw(QLatin1String("logout"), QJsonObject(), [](bool, const QJsonValue &, const QString &) {});
        QSettings().remove(QLatin1String("password")); api->password.clear(); api->sid.clear();
        autoTimer.stop(); tree->clear(); heads->clear(); showArticle(QJsonObject()); loggedIn = false;
        if (!ensureLogin(true)) close();
    }
    void setAutoRefresh(int minutes) { autoTimer.stop(); if (minutes > 0) autoTimer.start(minutes * 60000); }

    void fail(const QString &what, const QString &err) { statusBar()->showMessage(what + QLatin1String(": ") + err, 8000); }

    /* ---------------- feeds tree ---------------- */
    void loadTree(bool thenRefreshDue = false) {
        api->call(QLatin1String("getFeedTree"), QJsonObject(), [this, thenRefreshDue](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { fail(QLatin1String("Loading feeds"), err); return; }
            const QJsonObject o = c.toObject();
            feeds = o.value(QLatin1String("feeds")).toArray(); cats = o.value(QLatin1String("categories")).toArray();
            intervals = o.value(QLatin1String("intervals")).toObject(); defaultInterval = o.value(QLatin1String("default_interval")).toInt(3600);
            api->call(QLatin1String("getFeeds"), QJsonObject{{QLatin1String("cat_id"), -1}}, [this, thenRefreshDue, o](bool ok2, const QJsonValue &c2, const QString &) {
                QMap<int, int> special;
                if (ok2) for (const QJsonValue &v : c2.toArray()) special[v.toObject().value(QLatin1String("id")).toInt()] = v.toObject().value(QLatin1String("unread")).toInt();
                fillTree(special);
                if (thenRefreshDue && o.value(QLatin1String("due")).toInt() > 0) refresh(false);
            });
        });
    }
    QString ivName(int s) const {
        const QString n = intervals.value(QString::number(s)).toString();
        return !n.isEmpty() ? n : (s >= 3600 ? QString::number(s / 3600) + QLatin1String(" h") : QString::number(s / 60) + QLatin1String(" min"));
    }
    static QString ago(qint64 ts) {
        if (ts <= 0) return QLatin1String("never");
        const qint64 d = qMax<qint64>(0, QDateTime::currentSecsSinceEpoch() - ts);
        if (d < 60) return QLatin1String("just now");
        if (d < 3600) return QString::number(d / 60) + QLatin1String(" min ago");
        if (d < 86400) return QString::number(d / 3600) + QLatin1String(" h ago");
        return QString::number(d / 86400) + QLatin1String(" days ago");
    }
    void fillTree(const QMap<int, int> &special) {
        const int keep = curFeed;
        tree->blockSignals(true);
        tree->clear();
        auto add = [this](QTreeWidgetItem *parent, int kind, int id, const QString &title, int unread) {
            QTreeWidgetItem *it = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree);
            it->setText(0, title); it->setData(0, RoleKind, kind); it->setData(0, RoleId, id); it->setData(0, RoleUnread, unread);
            if (unread > 0) { it->setText(1, QString::number(unread)); QFont f = it->font(0); f.setBold(true); it->setFont(0, f); it->setFont(1, f); }
            Qt::ItemFlags fl = Qt::ItemIsEnabled | Qt::ItemIsSelectable;
            if (kind == KFeed) fl |= Qt::ItemIsDragEnabled;
            if (kind == KCat) { fl |= Qt::ItemIsDropEnabled; if (id > 0) fl |= Qt::ItemIsDragEnabled; fl &= ~Qt::ItemIsSelectable; }
            it->setFlags(fl);
            return it;
        };
        int total = 0; for (const QJsonValue &v : feeds) total += v.toObject().value(QLatin1String("unread")).toInt();
        add(0, KView, -4, QLatin1String("All articles"), special.value(-4, total));
        add(0, KView, -3, QLatin1String("Fresh (< 24 h)"), special.value(-3));
        add(0, KView, -1, QStringLiteral("★ Starred"), special.value(-1));
        QMap<int, QTreeWidgetItem *> catItem;
        catItem[0] = add(0, KCat, 0, QLatin1String("Uncategorized"), 0);
        for (const QJsonValue &v : cats) { const QJsonObject c = v.toObject(); catItem[c.value(QLatin1String("id")).toInt()] = add(0, KCat, c.value(QLatin1String("id")).toInt(), c.value(QLatin1String("title")).toString(), 0); }
        qint64 newest = 0;
        for (const QJsonValue &v : feeds) {
            const QJsonObject f = v.toObject();
            QTreeWidgetItem *parent = catItem.value(f.value(QLatin1String("category_id")).toInt(), catItem[0]);
            QTreeWidgetItem *it = add(parent, KFeed, f.value(QLatin1String("id")).toInt(), f.value(QLatin1String("title")).toString(), f.value(QLatin1String("unread")).toInt());
            const int iv = f.value(QLatin1String("update_interval")).toInt();
            const QString err = f.value(QLatin1String("last_error")).toString();
            it->setToolTip(0, f.value(QLatin1String("feed_url")).toString() + QLatin1String("\nchecked ") + ago(f.value(QLatin1String("last_updated")).toVariant().toLongLong())
                           + QStringLiteral(" · every ") + ivName(iv > 0 ? iv : defaultInterval) + (iv > 0 ? QString() : QLatin1String(" (site default)"))
                           + (err.isEmpty() ? QString() : QLatin1String("\nlast error: ") + err));
            if (!err.isEmpty()) it->setForeground(0, QColor(229, 83, 75));
            newest = qMax<qint64>(newest, f.value(QLatin1String("last_updated")).toVariant().toLongLong());
            parent->setData(0, RoleUnread, parent->data(0, RoleUnread).toInt() + f.value(QLatin1String("unread")).toInt());
        }
        for (QTreeWidgetItem *ci : catItem) {
            QFont f = ci->font(0); f.setCapitalization(QFont::AllUppercase); f.setPointSizeF(f.pointSizeF() * 0.85); ci->setFont(0, f);
            ci->setForeground(0, QApplication::palette().color(QPalette::Disabled, QPalette::Text));
            if (ci->data(0, RoleUnread).toInt() > 0) ci->setText(1, QString::number(ci->data(0, RoleUnread).toInt()));
            ci->setExpanded(true);
        }
        tree->expandAll();
        for (QTreeWidgetItemIterator i(tree); *i; ++i)
            if ((*i)->data(0, RoleKind).toInt() != KCat && (*i)->data(0, RoleId).toInt() == keep) { tree->setCurrentItem(*i); break; }
        tree->blockSignals(false);
        newestCheck = newest; updateStatus();
        if (heads->topLevelItemCount() == 0) loadHeadlines();
    }
    /* order straight from the tree (after a drag & drop) -> server */
    QJsonObject currentOrder() const {
        QJsonArray cs; QJsonObject fs;
        for (int i = 0; i < tree->topLevelItemCount(); ++i) {
            QTreeWidgetItem *c = tree->topLevelItem(i);
            if (c->data(0, RoleKind).toInt() != KCat) continue;
            const int cid = c->data(0, RoleId).toInt();
            if (cid > 0) cs.append(cid);
            QJsonArray ids;
            for (int j = 0; j < c->childCount(); ++j) if (c->child(j)->data(0, RoleKind).toInt() == KFeed) ids.append(c->child(j)->data(0, RoleId).toInt());
            fs.insert(QString::number(cid), ids);
        }
        return QJsonObject{{QLatin1String("categories"), cs}, {QLatin1String("feeds"), fs}};
    }
    void saveOrder() {
        api->call(QLatin1String("reorder"), currentOrder(), [this](bool ok, const QJsonValue &, const QString &err) {
            if (!ok) fail(QLatin1String("Saving the order"), err);
            loadTree();
        });
    }
    QJsonObject feedById(int id) const {
        for (const QJsonValue &v : feeds) if (v.toObject().value(QLatin1String("id")).toInt() == id) return v.toObject();
        return QJsonObject();
    }
    void treeMenu(const QPoint &pt) {
        QTreeWidgetItem *it = tree->itemAt(pt); if (!it) return;
        const int k = it->data(0, RoleKind).toInt(), id = it->data(0, RoleId).toInt();
        QMenu m(this);
        if (k == KFeed) {
            m.addAction(QStringLiteral("Feed settings…"), this, [this, id]() { feedSettings(id); });
            m.addAction(QLatin1String("Mark feed as read"), this, [this, id]() { catchup(id, false); });
            m.addAction(QLatin1String("Move up"), this, [this, it]() { moveItem(it, -1); });
            m.addAction(QLatin1String("Move down"), this, [this, it]() { moveItem(it, 1); });
            m.addSeparator();
            m.addAction(QStringLiteral("Unsubscribe…"), this, [this, id, it]() {
                if (QMessageBox::question(this, QLatin1String("Unsubscribe"), QLatin1String("Unsubscribe from ") + it->text(0) + QLatin1String(" and delete its articles?")) != QMessageBox::Yes) return;
                api->call(QLatin1String("unsubscribeFeed"), QJsonObject{{QLatin1String("feed_id"), id}}, [this, id](bool ok, const QJsonValue &, const QString &err) {
                    if (!ok) fail(QLatin1String("Unsubscribe"), err);
                    if (curFeed == id) curFeed = -4;
                    loadTree(); loadHeadlines();
                });
            });
        } else if (k == KCat) {
            m.addAction(QLatin1String("Mark category as read"), this, [this, id]() { catchup(id, true); });
            if (id > 0) {
                m.addAction(QLatin1String("Move up"), this, [this, it]() { moveItem(it, -1); });
                m.addAction(QLatin1String("Move down"), this, [this, it]() { moveItem(it, 1); });
                m.addAction(QLatin1String("Delete category (feeds go to Uncategorized)"), this, [this, id]() {
                    api->call(QLatin1String("removeCategory"), QJsonObject{{QLatin1String("category_id"), id}}, [this](bool ok, const QJsonValue &, const QString &err) {
                        if (!ok) fail(QLatin1String("Delete category"), err);
                        loadTree();
                    });
                });
            }
        } else {
            m.addAction(QLatin1String("Mark as read"), this, [this, id]() { catchup(id, false); });
        }
        m.exec(tree->viewport()->mapToGlobal(pt));
    }
    void moveItem(QTreeWidgetItem *it, int dir) {
        QTreeWidgetItem *p = it->parent();
        if (p) {
            const int i = p->indexOfChild(it), j = i + dir;
            if (j < 0 || j >= p->childCount()) return;
            p->takeChild(i); p->insertChild(j, it);
        } else {
            const int i = tree->indexOfTopLevelItem(it), j = i + dir;
            if (j < 0 || j >= tree->topLevelItemCount()) return;
            QTreeWidgetItem *o = tree->topLevelItem(j);
            if (o->data(0, RoleKind).toInt() != KCat || o->data(0, RoleId).toInt() <= 0) return;
            tree->takeTopLevelItem(i); tree->insertTopLevelItem(j, it);
        }
        saveOrder();
    }
    void catchup(int id, bool isCat) {
        api->call(QLatin1String("catchupFeed"), QJsonObject{{QLatin1String("feed_id"), id}, {QLatin1String("is_cat"), isCat}}, [this](bool ok, const QJsonValue &, const QString &err) {
            if (!ok) fail(QLatin1String("Mark as read"), err);
            loadTree(); loadHeadlines();
        });
    }
    void markViewRead() {
        if (QMessageBox::question(this, QLatin1String("Mark read"), QLatin1String("Mark everything in this view as read?")) != QMessageBox::Yes) return;
        catchup(curFeed, false);
    }

    /* ---------------- headlines + article ---------------- */
    void loadHeadlines() {
        if (!loggedIn) return;
        const int want = curFeed;
        QJsonObject b{{QLatin1String("feed_id"), curFeed}, {QLatin1String("limit"), 300},
                      {QLatin1String("view_mode"), aUnreadOnly->isChecked() ? QLatin1String("unread") : QLatin1String("all_articles")}};
        if (curFeed == -1) b.insert(QLatin1String("view_mode"), aUnreadOnly->isChecked() ? QLatin1String("marked") : QLatin1String("all_articles"));
        api->call(QLatin1String("getHeadlines"), b, [this, want](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { fail(QLatin1String("Loading headlines"), err); return; }
            if (want != curFeed) return;
            const int keep = curArticle;
            heads->blockSignals(true); heads->clear();
            for (const QJsonValue &v : c.toArray()) {
                const QJsonObject h = v.toObject();
                QTreeWidgetItem *it = new QTreeWidgetItem(heads);
                it->setData(0, RoleId, h.value(QLatin1String("id")).toInt());
                setHeadRow(it, h);
                it->setText(1, h.value(QLatin1String("title")).toString());
                it->setToolTip(1, h.value(QLatin1String("excerpt")).toString());
                it->setText(2, h.value(QLatin1String("feed_title")).toString());
                it->setText(3, QDateTime::fromSecsSinceEpoch(h.value(QLatin1String("updated")).toInt()).toString(QLatin1String("dd MMM HH:mm")));
                if (h.value(QLatin1String("id")).toInt() == keep) heads->setCurrentItem(it);
            }
            heads->blockSignals(false);
            applyFilter();
            if (heads->topLevelItemCount() == 0) showArticle(QJsonObject());
        });
    }
    void setHeadRow(QTreeWidgetItem *it, const QJsonObject &h) {
        const bool unread = h.value(QLatin1String("unread")).toBool(), star = h.value(QLatin1String("marked")).toBool();
        it->setText(0, star ? QStringLiteral("★") : QStringLiteral("☆"));
        it->setForeground(0, star ? QColor(224, 176, 78) : QApplication::palette().color(QPalette::Disabled, QPalette::Text));
        it->setData(0, RoleUnread, unread); it->setData(1, Qt::UserRole + 9, star);
        for (int c = 1; c < 4; ++c) { QFont f = heads->font(); f.setBold(unread); it->setFont(c, f); }
    }
    void applyFilter() {
        const QString t = filter->text().trimmed();
        for (int i = 0; i < heads->topLevelItemCount(); ++i) {
            QTreeWidgetItem *it = heads->topLevelItem(i);
            it->setHidden(!t.isEmpty() && !it->text(1).contains(t, Qt::CaseInsensitive) && !it->text(2).contains(t, Qt::CaseInsensitive));
        }
    }
    void step(int d) {
        int i = heads->currentItem() ? heads->indexOfTopLevelItem(heads->currentItem()) : -1;
        for (int n = 0; n < heads->topLevelItemCount(); ++n) {
            i += d;
            if (i < 0 || i >= heads->topLevelItemCount()) return;
            if (!heads->topLevelItem(i)->isHidden()) { heads->setCurrentItem(heads->topLevelItem(i)); heads->scrollToItem(heads->topLevelItem(i)); return; }
        }
    }
    void openArticle(int id) {
        curArticle = id;
        api->call(QLatin1String("getArticle"), QJsonObject{{QLatin1String("article_id"), QString::number(id)}}, [this, id](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { fail(QLatin1String("Loading the article"), err); return; }
            const QJsonArray a = c.toArray();
            if (a.isEmpty() || id != curArticle) return;
            QJsonObject art = a.first().toObject();
            if (art.value(QLatin1String("unread")).toBool()) {          // opening an article marks it read
                updateArticle(id, 2, 0);
                art.insert(QLatin1String("unread"), false);
                adjustUnread(art.value(QLatin1String("feed_id")).toInt(), -1);
            }
            showArticle(art);
            if (QTreeWidgetItem *it = headItem(id)) setHeadRow(it, art);
        });
    }
    QTreeWidgetItem *headItem(int id) const {
        for (int i = 0; i < heads->topLevelItemCount(); ++i) if (heads->topLevelItem(i)->data(0, RoleId).toInt() == id) return heads->topLevelItem(i);
        return 0;
    }
    void showArticle(const QJsonObject &a) {
        curArt = a;
        const bool has = !a.isEmpty();
        starBtn->setEnabled(has); readBtn->setEnabled(has);
        if (!has) { artTitle->setText(QString()); artMeta->setText(QString()); body->showHtml(QLatin1String("<p style='color:gray'>Pick an article.</p>"), QUrl()); return; }
        const QString link = a.value(QLatin1String("link")).toString();
        artTitle->setText(QString(QLatin1String("<a href=\"%1\" style=\"text-decoration:none\">%2</a>")).arg(link.toHtmlEscaped(), a.value(QLatin1String("title")).toString().toHtmlEscaped()));
        QString meta = a.value(QLatin1String("feed_title")).toString() + QStringLiteral(" · ") + QDateTime::fromSecsSinceEpoch(a.value(QLatin1String("updated")).toInt()).toString(QLatin1String("ddd dd MMM yyyy HH:mm"));
        if (!a.value(QLatin1String("author")).toString().isEmpty()) meta += QStringLiteral(" · ") + a.value(QLatin1String("author")).toString();
        artMeta->setText(meta);
        starBtn->setText(a.value(QLatin1String("marked")).toBool() ? QStringLiteral("★ Starred (S)") : QStringLiteral("☆ Star (S)"));
        readBtn->setText(a.value(QLatin1String("unread")).toBool() ? QLatin1String("Mark read (M)") : QLatin1String("Mark unread (M)"));
        const QPalette p = QApplication::palette();
        body->document()->setDefaultStyleSheet(QString(QLatin1String("body{color:%1} a{color:%2} pre{background:%3} img{max-width:100%}"))
                                               .arg(p.color(QPalette::Text).name(), p.color(QPalette::Link).name(), p.color(QPalette::AlternateBase).name()));
        const QString c = a.value(QLatin1String("content")).toString();
        body->showHtml(c.isEmpty() ? QLatin1String("<i>(no content stored)</i>") : c, QUrl(link));
    }
    void updateArticle(int id, int field, int mode) {
        api->call(QLatin1String("updateArticle"), QJsonObject{{QLatin1String("article_ids"), QString::number(id)}, {QLatin1String("field"), field}, {QLatin1String("mode"), mode}},
                  [this](bool ok, const QJsonValue &, const QString &err) { if (!ok) fail(QLatin1String("Saving"), err); });
    }
    /* one article read / unread: its feed, its category, All and the status bar change together */
    void adjustUnread(int feedId, int delta) {
        auto bump = [delta](QTreeWidgetItem *it, bool bold) {
            const int n = qMax(0, it->data(0, RoleUnread).toInt() + delta);
            it->setData(0, RoleUnread, n); it->setText(1, n > 0 ? QString::number(n) : QString());
            if (bold) { QFont f = it->font(0); f.setBold(n > 0); it->setFont(0, f); it->setFont(1, f); }
        };
        for (QTreeWidgetItemIterator i(tree); *i; ++i) {
            const int k = (*i)->data(0, RoleKind).toInt(), id = (*i)->data(0, RoleId).toInt();
            if (k == KFeed && id == feedId) { bump(*i, true); if ((*i)->parent()) bump((*i)->parent(), false); }
            else if (k == KView && id == -4) bump(*i, true);
        }
        updateStatus();
    }
    void updateStatus() {
        int all = 0;
        for (int i = 0; i < tree->topLevelItemCount(); ++i)
            if (tree->topLevelItem(i)->data(0, RoleKind).toInt() == KView && tree->topLevelItem(i)->data(0, RoleId).toInt() == -4) all = tree->topLevelItem(i)->data(0, RoleUnread).toInt();
        statusL->setText(QString(QStringLiteral("checked %1 · every %2 · %3 unread")).arg(ago(newestCheck), ivName(defaultInterval)).arg(all));
    }
    qint64 newestCheck = 0;
    void toggleStar() {
        if (curArt.isEmpty()) return;
        const bool now = !curArt.value(QLatin1String("marked")).toBool();
        updateArticle(curArticle, 0, now ? 1 : 0);
        curArt.insert(QLatin1String("marked"), now); curArt.insert(QLatin1String("starred"), now);
        showArticle(curArt);
        if (QTreeWidgetItem *it = headItem(curArticle)) setHeadRow(it, curArt);
    }
    void toggleRead() {
        if (curArt.isEmpty()) return;
        const bool unread = !curArt.value(QLatin1String("unread")).toBool();
        updateArticle(curArticle, 2, unread ? 1 : 0);
        curArt.insert(QLatin1String("unread"), unread);
        adjustUnread(curArt.value(QLatin1String("feed_id")).toInt(), unread ? 1 : -1);
        showArticle(curArt);
        if (QTreeWidgetItem *it = headItem(curArticle)) setHeadRow(it, curArt);
    }
    void openInBrowser() { if (!curArt.isEmpty()) QDesktopServices::openUrl(QUrl(curArt.value(QLatin1String("link")).toString())); }

    /* ---------------- refresh ---------------- */
    void refresh(bool force, int round = 0, int done = 0, int added = 0) {
        if (!loggedIn || (refreshing && round == 0)) return;
        refreshing = true; aRefresh->setEnabled(false);
        QJsonObject b; if (force) b.insert(QLatin1String("force"), true);
        api->call(QLatin1String("updateFeeds"), b, [this, force, round, done, added](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { refreshing = false; aRefresh->setEnabled(true); fail(QLatin1String("Refresh"), err); return; }
            const QJsonObject o = c.toObject();
            const int d = done + o.value(QLatin1String("updated")).toInt(), a = added + o.value(QLatin1String("new_articles")).toInt();
            const int left = o.value(QLatin1String("remaining")).toInt();
            if (left > 0 && o.value(QLatin1String("updated")).toInt() > 0 && round < 40) {          // big lists come in batches
                statusBar()->showMessage(QString(QStringLiteral("Fetched %1 feed(s), %2 to go…")).arg(d).arg(left));
                refresh(force, round + 1, d, a); return;
            }
            refreshing = false; aRefresh->setEnabled(true);
            lastRefreshNote = QString(QLatin1String("%1%2 feed(s) checked, %3 new article(s)")).arg(force ? QString() : QLatin1String("Auto-refresh: ")).arg(d).arg(a);
            statusBar()->showMessage(lastRefreshNote, 6000);
            loadTree(); if (a > 0) loadHeadlines();
        }, 180000);
    }
    QString lastRefreshNote;

    /* ---------------- subscribe / categories / feed settings ---------------- */
    QComboBox *catCombo(int sel) const {
        QComboBox *cb = new QComboBox();
        cb->addItem(QLatin1String("Uncategorized"), 0);
        for (const QJsonValue &v : cats) cb->addItem(v.toObject().value(QLatin1String("title")).toString(), v.toObject().value(QLatin1String("id")).toInt());
        cb->setCurrentIndex(qMax(0, cb->findData(sel)));
        return cb;
    }
    void subscribe() {
        QDialog d(this); d.setWindowTitle(QLatin1String("Subscribe"));
        QFormLayout *f = new QFormLayout(&d);
        QLineEdit *url = new QLineEdit(); url->setPlaceholderText(QLatin1String("https://example.com/feed.xml")); url->setMinimumWidth(380);
        const QString clip = QApplication::clipboard()->text().trimmed();
        if (clip.startsWith(QLatin1String("http"))) url->setText(clip);
        QComboBox *cat = catCombo(0);
        f->addRow(QLatin1String("Feed URL"), url); f->addRow(QLatin1String("Category"), cat);
        QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept); connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
        f->addRow(bb);
        if (d.exec() != QDialog::Accepted || url->text().trimmed().isEmpty()) return;
        statusBar()->showMessage(QStringLiteral("Fetching the feed…"));
        api->call(QLatin1String("subscribeToFeed"), QJsonObject{{QLatin1String("feed_url"), url->text().trimmed()}, {QLatin1String("category_id"), cat->currentData().toInt()}},
                  [this](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { fail(QLatin1String("Subscribe"), err); return; }
            const QJsonObject s = c.toObject().value(QLatin1String("status")).toObject();
            const int code = s.value(QLatin1String("code")).toInt();
            if (code == 1) statusBar()->showMessage(s.value(QLatin1String("message")).toString(), 6000);
            else QMessageBox::warning(this, QLatin1String("Subscribe"), s.value(QLatin1String("message")).toString(QLatin1String("Could not subscribe")));
            loadTree(); loadHeadlines();
        }, 120000);
    }
    void addCategory() {
        bool ok = false;
        const QString t = QInputDialog::getText(this, QLatin1String("New category"), QLatin1String("Name"), QLineEdit::Normal, QString(), &ok).trimmed();
        if (!ok || t.isEmpty()) return;
        api->call(QLatin1String("addCategory"), QJsonObject{{QLatin1String("title"), t}}, [this](bool ok2, const QJsonValue &, const QString &err) {
            if (!ok2) QMessageBox::warning(this, QLatin1String("New category"), err);
            loadTree();
        });
    }
    void feedSettings(int id) {
        const QJsonObject f = feedById(id); if (f.isEmpty()) return;
        QDialog d(this); d.setWindowTitle(QLatin1String("Feed settings - ") + f.value(QLatin1String("title")).toString());
        QFormLayout *fl = new QFormLayout(&d);
        QLabel *u = new QLabel(f.value(QLatin1String("feed_url")).toString()); u->setTextInteractionFlags(Qt::TextSelectableByMouse); u->setWordWrap(true);
        QLabel *info = new QLabel(QLatin1String("Checked ") + ago(f.value(QLatin1String("last_updated")).toVariant().toLongLong())
                                  + (f.value(QLatin1String("last_error")).toString().isEmpty() ? QString() : QStringLiteral(" · last error: ") + f.value(QLatin1String("last_error")).toString()));
        info->setWordWrap(true);
        QComboBox *cat = catCombo(f.value(QLatin1String("category_id")).toInt());
        QComboBox *iv = new QComboBox();
        iv->addItem(QLatin1String("Site default (") + ivName(defaultInterval) + QLatin1String(")"), 0);
        QList<int> secs; for (const QString &k : intervals.keys()) secs << k.toInt();
        std::sort(secs.begin(), secs.end());
        for (int s : secs) iv->addItem(ivName(s), s);
        iv->setCurrentIndex(qMax(0, iv->findData(f.value(QLatin1String("update_interval")).toInt())));
        fl->addRow(QLatin1String("URL"), u); fl->addRow(QString(), info); fl->addRow(QLatin1String("Category"), cat); fl->addRow(QLatin1String("Refresh every"), iv);
        QDialogButtonBox *bb = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        connect(bb, &QDialogButtonBox::accepted, &d, &QDialog::accept); connect(bb, &QDialogButtonBox::rejected, &d, &QDialog::reject);
        fl->addRow(bb);
        if (d.exec() != QDialog::Accepted) return;
        QJsonObject b{{QLatin1String("feed_id"), id}, {QLatin1String("update_interval"), iv->currentData().toInt()}};
        if (cat->currentData().toInt() != f.value(QLatin1String("category_id")).toInt()) b.insert(QLatin1String("category_id"), cat->currentData().toInt());
        api->call(QLatin1String("setFeed"), b, [this](bool ok, const QJsonValue &, const QString &err) {
            if (!ok) fail(QLatin1String("Feed settings"), err); else statusBar()->showMessage(QLatin1String("Feed saved"), 4000);
            loadTree();
        });
    }

    /* ---------------- OPML ---------------- */
    void importOpml(const QString &given = QString()) {
        const QString fn = given.isEmpty() ? QFileDialog::getOpenFileName(this, QLatin1String("Import OPML"), QString(), QLatin1String("OPML (*.opml *.xml);;All files (*)")) : given;
        if (fn.isEmpty()) return;
        QFile f(fn); if (!f.open(QIODevice::ReadOnly)) { QMessageBox::warning(this, QLatin1String("Import OPML"), f.errorString()); return; }
        const QString text = QString::fromUtf8(f.readAll());
        api->call(QLatin1String("importOpml"), QJsonObject{{QLatin1String("opml"), text}}, [this](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { QMessageBox::warning(this, QLatin1String("Import OPML"), err); return; }
            const QJsonObject o = c.toObject();
            lastImport = QString(QLatin1String("%1 feed(s) added, %2 already there, %3 new categor%4%5"))
                .arg(o.value(QLatin1String("added")).toInt()).arg(o.value(QLatin1String("duplicates")).toInt()).arg(o.value(QLatin1String("categories")).toInt())
                .arg(o.value(QLatin1String("categories")).toInt() == 1 ? QLatin1String("y") : QLatin1String("ies"))
                .arg(o.value(QLatin1String("invalid")).toInt() ? QString(QLatin1String(", %1 invalid")).arg(o.value(QLatin1String("invalid")).toInt()) : QString());
            statusBar()->showMessage(QLatin1String("OPML: ") + lastImport, 8000);
            loadTree();
            if (o.value(QLatin1String("added")).toInt() > 0) refresh(false);
        });
    }
    QString lastImport;
    void exportOpml(const QString &given = QString()) {
        const QString fn = given.isEmpty() ? QFileDialog::getSaveFileName(this, QLatin1String("Export OPML"), QLatin1String("feeds-") + QDate::currentDate().toString(Qt::ISODate) + QLatin1String(".opml"),
                                                                        QLatin1String("OPML (*.opml)")) : given;
        if (fn.isEmpty()) return;
        api->call(QLatin1String("exportOpml"), QJsonObject(), [this, fn](bool ok, const QJsonValue &c, const QString &err) {
            if (!ok) { QMessageBox::warning(this, QLatin1String("Export OPML"), err); return; }
            QFile f(fn);
            if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) { QMessageBox::warning(this, QLatin1String("Export OPML"), f.errorString()); return; }
            f.write(c.toObject().value(QLatin1String("opml")).toString().toUtf8());
            statusBar()->showMessage(QLatin1String("Saved ") + fn, 6000);
        });
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QLatin1String("SRSS")); QApplication::setApplicationName(QLatin1String("SRSS Reader"));
    MainWindow w; w.resize(1250, 780);
    w.show();
    QTimer::singleShot(0, &w, [&w]() { if (!w.ensureLogin()) QApplication::quit(); });
    return app.exec();
}
#include "main.moc"
