//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	kafkaImage   = "docker.io/apache/kafka:4.3.2@sha256:852a0d49fc4e656b022e7f23785411802c9a088c78a7c5e39f33969de9c227a7"
	natsImage    = "docker.io/library/nats:2.15.4-alpine@sha256:fa092d225d8f01cf6a2e8dd0cb51f2dc9457a4cabc47996c18eb1c0bd79aa523"
	natsBoxImage = "docker.io/natsio/nats-box@sha256:5162fca0f56ebe6f78e612e1ded143ce978e088393476033020e6251358dba6f"
)

// broker makes a broker without a policy, and three clients with one: the producers
// plain and labeled, and the consumer.
func broker(t *testing.T, protocol, brokerImage, clientImage string, port int32, env ...corev1.EnvVar) (plain, labeled, consumer pod) {
	t.Helper()
	ns := namespace(t, "e2e-"+strings.ToLower(protocol), "baseline")
	policy(t, ns, "clients", `
workloadSelector: {matchExpressions: [{key: app, operator: NotIn, values: [broker]}]}
sources:
  - name: broker
    match: {kubernetesService: {name: broker}, protocol: `+protocol+`}
    applyLabel: {secrecyTier: 0, integrityTier: 200}
sinkGuards:
  - name: broker
    target: {kubernetesService: {name: broker}, protocol: `+protocol+`}
    bounds: {maxSecrecyTier: 192, allowedCompartments: [CustomerPII], minIntegrityTier: 0}
`)
	secret(t, ns, "customer", customerData)
	if err := createService(t.Context(), ns, "broker", corev1.ServicePort{Port: port}); err != nil {
		t.Fatal(err)
	}
	mustPod(t, ns, "broker", onNode(nodes[1]), func(p *corev1.Pod) {
		c := &p.Spec.Containers[0]
		c.Image, c.Env = brokerImage, env
		c.ReadinessProbe.ProbeHandler = corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(port)}}
	})
	waitService(t, fmt.Sprintf("broker.%s:%d", ns, port))
	idle := func(p *corev1.Pod) {
		c := &p.Spec.Containers[0]
		c.Image, c.Command, c.ReadinessProbe = clientImage, []string{"sleep", "infinity"}, nil
	}
	plain = mustPod(t, ns, "plain", onNode(nodes[0]), idle)
	labeled = mustPod(t, ns, "labeled", onNode(nodes[0]), idle, withSecret("customer"))
	consumer = mustPod(t, ns, "consumer", onNode(nodes[1]), idle)
	return plain, labeled, consumer
}

func TestKafka(t *testing.T) {
	t.Parallel()
	const address = "broker.e2e-kafka.svc:9092"
	plain, labeled, consumer := broker(
		t, "Kafka", kafkaImage, kafkaImage, 9092,
		corev1.EnvVar{Name: "KAFKA_NODE_ID", Value: "1"},
		corev1.EnvVar{Name: "KAFKA_PROCESS_ROLES", Value: "broker,controller"},
		corev1.EnvVar{Name: "KAFKA_LISTENERS", Value: "PLAINTEXT://:9092,CONTROLLER://localhost:9093"},
		corev1.EnvVar{Name: "KAFKA_ADVERTISED_LISTENERS", Value: "PLAINTEXT://" + address},
		corev1.EnvVar{Name: "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP", Value: "PLAINTEXT:PLAINTEXT,CONTROLLER:PLAINTEXT"},
		corev1.EnvVar{Name: "KAFKA_CONTROLLER_LISTENER_NAMES", Value: "CONTROLLER"},
		corev1.EnvVar{Name: "KAFKA_CONTROLLER_QUORUM_VOTERS", Value: "1@localhost:9093"},
		corev1.EnvVar{Name: "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR", Value: "1"},
	)
	send := func(producer pod, topic string) {
		t.Helper()
		if out, err := producer.run(t.Context(), "record of "+producer.name+"\n", []string{
			"/opt/kafka/bin/kafka-console-producer.sh", "--bootstrap-server", address, "--topic", topic,
		}); err != nil {
			t.Fatalf("%s: %v: %s", producer.name, err, out)
		}
	}
	receive := func(topic, want string) {
		t.Helper()
		out, err := consumer.run(t.Context(), "", []string{
			"/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server", address, "--topic", topic,
			"--from-beginning", "--max-messages", "1", "--timeout-ms", "60000",
		})
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("the consumer got %q, %v", out, err)
		}
	}
	send(plain, "public")
	receive("public", "record of plain")
	consumer.expectLabel(t, 0, 200)
	send(labeled, "private")
	receive("private", "record of labeled")
	consumer.expectLabel(t, customerSecrecy, 200, customerPII)
}

func TestNATS(t *testing.T) {
	t.Parallel()
	plain, labeled, consumer := broker(t, "NATS", natsImage, natsBoxImage, 4222)
	const address = "nats://broker.e2e-nats.svc:4222"
	transfer := func(producer pod, subject string) {
		t.Helper()
		s := consumer.start(t, []string{"sh", "-c", "exec nats --server " + address + " sub " + subject + " --count 1 --wait 60s 2>&1"})
		wait := func(want string) {
			t.Helper()
			var lines strings.Builder
			for {
				line, err := s.out.ReadString('\n')
				lines.WriteString(line)
				if strings.Contains(line, want) {
					return
				}
				if err != nil {
					t.Fatalf("waiting for %q: %v: %s", want, err, lines.String())
				}
			}
		}
		wait("Subscribing on " + subject)
		if out, err := producer.run(t.Context(), "", []string{"nats", "--server", address, "pub", subject, "message of " + producer.name}); err != nil {
			t.Fatalf("%s: %v: %s", producer.name, err, out)
		}
		wait("message of " + producer.name)
	}
	transfer(plain, "public")
	consumer.expectLabel(t, 0, 200)
	transfer(labeled, "private")
	consumer.expectLabel(t, customerSecrecy, 200, customerPII)
}
