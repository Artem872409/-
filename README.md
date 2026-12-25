import java.awt.*;
import java.util.*;
import java.security.*;
import java.time.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import javax.swing.*;

public class Vote {
    static final SecureRandom rng = new SecureRandom();
    static byte[] random(int n) {
        byte[] b = new byte[n];
        rng.nextBytes(b);
        return b;
    }
    static void check(boolean ok, String msg) {
        if (!ok) throw new IllegalArgumentException(msg);
    }
    static byte[] derive(char[] password, byte[] salt)
            throws Exception {
        var spec = new PBEKeySpec(password, salt, 600000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(password, ' ');
        }
    }
    private static final String ADMIN = "admin";
    private static final byte[] salt = random(16);
    private static byte[] hash;
    static void init() throws Exception {
        String pass = System.getenv("VOTE_ADMIN_PASSWORD");
        if (pass == null || pass.isBlank()) pass = "DemoAdmin!";
        hash = derive(pass.toCharArray(), salt);
    }
    record Account(String name, boolean admin) {}
    static Account participant(String input) {
        String name = java.text.Normalizer.normalize(input,
                        java.text.Normalizer.Form.NFKC)
                .replaceAll("(?U)\\s+", " ").strip()
                .toLowerCase(Locale.ROOT);
        check(name.matches("[\\p{L}][\\p{L}\\p{M} .’'-]{0,59}"),
                "Введите имя от 1 до 60 знаков, начиная с буквы");
        check(!name.equals(ADMIN) && !name.equals("администратор"),
                "Используйте вход администратора");
        return new Account(name, false);
    }
    static Account login(String name, char[] pass) throws Exception {
        byte[] candidate = derive(pass, salt);
        check(ADMIN.equals(name.strip()) &&
                        MessageDigest.isEqual(hash, candidate),
                "Неверный логин или пароль");
        return new Account(ADMIN, true);
    }
    record Paper(byte[] iv, byte[] data) {}
    static class Poll {
        final String question;
        final String[] options;
        final Instant start, end;
        final SecretKey key = new SecretKeySpec(random(32), "AES");
        final Set<Account> used = new HashSet<>();
        final ArrayList<Paper> box = new ArrayList<>();
        Poll(Account a, String q, String list, Instant t, int minutes) {
            check(a.admin, "Создание доступно администратору");
            question = q.strip();
            options = Arrays.stream(list.split(";", -1))
                    .map(String::strip).toArray(String[]::new);
            check(!question.toLowerCase(Locale.ROOT).startsWith("<html")
                            && Arrays.stream(options).noneMatch(v ->
                            v.toLowerCase(Locale.ROOT).startsWith("<html")),
                    "Введите обычный текст без HTML");
            check(!question.isEmpty() && question.length() <= 48,
                    "Введите тему до 48 знаков");
            check(options.length >= 2 && options.length <= 6,
                    "Нужно от 2 до 6 вариантов");
            Set<String> names = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
            for (String s : options)
                check(!s.isEmpty() && s.length() <= 25 && names.add(s),
                        "Проверьте варианты (до 25 знаков, без повторов)");
            check(minutes > 0 && minutes <= 1440, "Проверьте длительность");
            start = t;
            end = t.plusSeconds(minutes * 60L);
        }
        Cipher cipher(int mode, byte[] iv) throws Exception {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(mode, key, new GCMParameterSpec(128, iv));
            return c;
        }
        synchronized void vote(Account a, int i, Instant now)
                throws Exception {
            check(!a.admin, "Администратор не голосует");
            check(!now.isBefore(start) && now.isBefore(end),
                    "Приём голосов закрыт");
            check(!used.contains(a), "Ваш голос уже принят");
            check(i >= 0 && i < options.length, "Выберите вариант");
            byte[] iv = random(12);
            byte[] data = cipher(Cipher.ENCRYPT_MODE, iv)
                    .doFinal(new byte[]{(byte)i});
            box.add(rng.nextInt(box.size()+1), new Paper(iv, data));
            used.add(a);
        }
        synchronized int[] count(Account a, Instant now)
                throws Exception {
            check(a.admin, "Итоги доступны администратору");
            check(!now.isBefore(end), "Голосование ещё не завершено");
            check(box.size() == used.size(), "Нарушен баланс");
            int[] result = new int[options.length];
            for (Paper p : box) {
                byte[] b = cipher(Cipher.DECRYPT_MODE, p.iv)
                        .doFinal(p.data);
                check(b.length == 1 && b[0] >= 0 && b[0] < result.length,
                        "Недопустимый бюллетень");
                result[b[0]]++;
            }
            return result;
        }
    }
    static Poll poll;
    static Account current;
    static JFrame frame;
    static JPanel panel = new JPanel(new GridLayout(0,1,6,6));
    static JLabel status = new JLabel();
    static JLabel clock = new JLabel();
    interface Action { void run() throws Exception; }
    static void button(String text, Action action) {
        JButton b = new JButton(text);
        panel.add(b);
        b.addActionListener(e -> {
            try { action.run(); }
            catch (GeneralSecurityException ex) {
                status.setText("Ошибка защиты данных. Операция отменена");
            } catch (Exception ex) { status.setText(ex.getMessage()); }
        });
    }
    static void title(String s) {
        panel.removeAll();
        JLabel label = new JLabel(s);
        label.setFont(new Font("Dialog", Font.BOLD, 20));
        label.setForeground(new Color(22,65,112));
        panel.add(label);
        status.setText(" ");
        status.setForeground(new Color(148,39,23));
    }
    static void tick() {
        if (poll == null) return;
        Instant t = Instant.now();
        boolean early = t.isBefore(poll.start);
        long ms = Duration.between(t, early ? poll.start : poll.end)
                .toMillis();
        clock.setText(ms <= 0 ? "Приём завершён" :
                (early ? "До начала: " : "До закрытия: ") + (ms+999)/1000+" с");
    }
    static void finish() {
        panel.add(status);
        if (current != null) button("Выйти", Vote::enter);
        panel.revalidate();
        panel.repaint();
    }
    static void enter() {
        current = null;
        title("Вход в программу голосования");
        var name = new JTextField();
        panel.add(new JLabel("Имя участника"));
        panel.add(name);
        button("Войти как участник", () -> {
            current = participant(name.getText());
            voter();
        });
        button("Вход администратора", Vote::adminLogin);
        finish();
    }
    static void adminLogin() {
        current = null;
        title("Вход администратора");
        var name = new JTextField();
        var password = new JPasswordField();
        panel.add(new JLabel("Логин"));
        panel.add(name);
        panel.add(new JLabel("Пароль"));
        panel.add(password);
        button("Войти", () -> {
            char[] value = password.getPassword();
            password.setText("");
            current = login(name.getText(), value);
            admin();
        });
        button("Назад", Vote::enter);
        finish();
    }
    static void admin() {
        title("Панель администратора");
        if (poll != null) {
            panel.add(new JLabel(poll.question));
            tick();
            panel.add(clock);
            button("Показать итоги", Vote::results);
        }
        if (poll == null || !Instant.now().isBefore(poll.end)) {
            var q = new JTextField();
            var list = new JTextField();
            var delay = new JSpinner(new SpinnerNumberModel(0,0,1440,1));
            var length = new JSpinner(new SpinnerNumberModel(5,1,1440,1));
            panel.add(new JLabel("Тема голосования (до 48 знаков)"));
            panel.add(q);
            panel.add(new JLabel(
                    "Варианты ответа (от 2 до 6, через точку с запятой)"));
            panel.add(list);
            JPanel time = new JPanel(new GridLayout(1,4));
            time.add(new JLabel("Старт через (мин)"));
            time.add(delay);
            time.add(new JLabel("Длительность (мин)"));
            time.add(length);
            panel.add(time);
            button("Создать опрос", () -> {
                delay.commitEdit();
                length.commitEdit();
                Poll next = new Poll(current,q.getText(),list.getText(),
                        Instant.now().plusSeconds(60L*(int)delay.getValue()),
                        (int)length.getValue());
                if (poll != null && JOptionPane.showConfirmDialog(frame,
                        "Заменить опрос и удалить итоги?", "Новый опрос",
                        JOptionPane.YES_NO_OPTION) != 0) return;
                poll = next;
                admin();
            });
        }
        finish();
    }
    static void voter() {
        title("Голосование");
        if (poll == null) panel.add(new JLabel("Опрос не создан"));
        else {
            panel.add(new JLabel(poll.question));
            tick();
            panel.add(clock);
            ButtonGroup group = new ButtonGroup();
            for (int i=0;i<poll.options.length;i++) {
                JRadioButton b = new JRadioButton(poll.options[i]);
                b.setActionCommand(""+i);
                group.add(b);
                panel.add(b);
            }
            button("Подать голос", () -> {
                var item = group.getSelection();
                int i = item == null ? -1 :
                        Integer.parseInt(item.getActionCommand());
                poll.vote(current, i, Instant.now());
                enter();
                status.setText("Голос принят. Сеанс завершён");
            });
        }
        finish();
    }
    static void results() throws Exception {
        int[] n = poll.count(current, Instant.now());
        int total = Arrays.stream(n).sum();
        title("Итоги голосования");
        panel.add(new JLabel(poll.question));
        panel.add(new JLabel("Принято бюллетеней: " + total));
        for (int i=0;i<n.length;i++) {
            JProgressBar bar = new JProgressBar(0,Math.max(1,total));
            bar.setValue(n[i]);
            bar.setStringPainted(true);
            bar.setString(poll.options[i]+"   "+n[i]+(total==0 ? "" :
                    String.format(Locale.ROOT,"  (%.1f %%)",100.0*n[i]/total)));
            panel.add(bar);
        }
        button("Вернуться", Vote::admin);
        finish();
    }
    public static void main(String[] args) throws Exception {
        init();
        panel.setBorder(BorderFactory.createEmptyBorder(18,24,18,24));
        SwingUtilities.invokeLater(() -> {
            frame = new JFrame("Голосование");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setContentPane(panel);
            enter();
            frame.setSize(780,590);
            frame.setLocationRelativeTo(null);
            frame.setVisible(true);
            new javax.swing.Timer(500,e -> tick()).start();
        });
    }
}

